"""The ``auth_headers`` default lane and the opt-in ``bare_bearer`` /
``bare_bearer_strict`` lanes in log text.

Pinned by observable output: header values masked while the non-secret frame
survives, bare-Bearer token runs masked to ``Bearer ***`` across short,
digit-bearing, hyphenated, quoted, and escaped framings, the overlap-union
interaction when both grammars are selected, and identity return on non-matches.

Documented literal by literal:

- auth_headers / cookie_headers / oauth_tokens / jwt_tokens /
  presigned_url_sigs: the five protocol credential shapes. Each preserves the
  non-secret frame (header name, scheme, key, delimiter) and masks only the
  value; ``auth_headers`` runs before ``cookie_headers`` and ``jwt_tokens`` so
  ``Authorization: Bearer eyJ...`` keeps its frame, and ``cookie_headers``
  masks cookie values whole before ``api_key_headers``, ``oauth_tokens``,
  ``jwt_tokens``, conninfo, and ``secret_tokens``.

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
"""

from __future__ import annotations

import pytest

from scrub_support import (
    AUTH,
    AWS_TOKEN,
    BARE_BEARER,
    BARE_BEARER_STRICT,
    JWT,
    JWT_TOKEN,
    SLACK_TOKEN,
)
from tors import (
    LOG_RULES_ALL,
    LOG_RULES_DEFAULT,
    scrub_log_text,
)

# The composed correlation tokens `scrub_secrets` emits (`<head>~<12 lowercase
# hex>`), taken from the shapes the docs pin. A composed value is already the
# redacted form, so every value-masking rule must leave it alone.
BEARER_TOKEN = "Bearer~72035ff4e252"


class TestAuthHeaders:
    def test_raw_header_preserves_the_prefix_and_masks_the_value(self) -> None:
        assert scrub_log_text("Authorization: Bearer abc.def-123", AUTH) == (
            "Authorization: Bearer ***"
        )

    def test_json_and_repr_frames_keep_their_quotes(self) -> None:
        assert scrub_log_text('"Authorization": "Bearer abc"', AUTH) == (
            '"Authorization": "Bearer ***"'
        )
        assert scrub_log_text("'Authorization': 'Bearer abc'", AUTH) == (
            "'Authorization': 'Bearer ***'"
        )

    def test_escaped_frame_keeps_its_escapes(self) -> None:
        assert scrub_log_text('\\"Authorization\\": \\"Bearer abc\\"', AUTH) == (
            '\\"Authorization\\": \\"Bearer ***\\"'
        )

    def test_header_name_and_scheme_are_case_insensitive(self) -> None:
        assert scrub_log_text("aUTHORIZATION: bEaReR abc", AUTH) == (
            "aUTHORIZATION: bEaReR ***"
        )

    def test_token_and_basic_mask_behind_the_header(self) -> None:
        assert scrub_log_text("Authorization: Token abc123", AUTH) == (
            "Authorization: Token ***"
        )
        assert scrub_log_text("Authorization: Basic dXNlcjpwYXNz", AUTH) == (
            "Authorization: Basic ***"
        )

    def test_bare_scheme_masks_only_guarded_credentials(self) -> None:
        assert scrub_log_text("sent bearer abc1234567890abc ok", AUTH) == (
            "sent bearer *** ok"
        )
        for text in [
            "Basic information follows",
            "Token revocation is next",
            # Short credentials stay: a bare scheme has no frame to tell it
            # apart from prose, so only a long digit-bearing value masks.
            "Basic dXNlcjpwYXNz",
            "sent bearer abc123 ok",
        ]:
            assert scrub_log_text(text, AUTH) is text, text

    def test_the_separator_never_crosses_a_newline(self) -> None:
        # Horizontal whitespace only: a tab is a separator, a newline is
        # not (the value would belong to the next line's prose).
        assert scrub_log_text("Authorization: Bearer\tabc", AUTH) == (
            "Authorization: Bearer\t***"
        )
        assert scrub_log_text("Bearer\ta123456789012345", AUTH) == "Bearer\t***"
        for text in [
            "Authorization: Bearer\nabc",
            "Bearer\na123456789012345",
        ]:
            assert scrub_log_text(text, AUTH) is text, text

    def test_a_missing_value_or_header_colon_is_identity(self) -> None:
        for text in ["Authorization: Bearer", "Bearer", "Bearer "]:
            assert scrub_log_text(text, AUTH) is text, text
        # A headerless `Authorization` is not a header; the bare-scheme arm
        # still masks a guarded credential behind it.
        assert scrub_log_text("Authorization Bearer a123456789012345", AUTH) == (
            "Authorization Bearer ***"
        )

    def test_identity_when_nothing_fires(self) -> None:
        text = "no credentials here at all"
        assert scrub_log_text(text, AUTH) is text

    def test_the_masked_frame_is_a_fixed_point(self) -> None:
        once = scrub_log_text("Authorization: Bearer abc", AUTH)
        assert scrub_log_text(once, AUTH) == once

    def test_bare_scheme_prose_and_unguarded_values_survive(self) -> None:
        for text in [
            "bearer bond custodian",
            "bearer of bad news",
            "token revocation service",
            "token rate-limiting-algorithm",
            "basic authentication reviewer",
            # >= 16 bytes but no ASCII digit: fails the digit guard.
            "Bearer abcdefghijklmnop",
            "Token abcdefghijklmnop",
            "Basic abcdefghijklmnop",
            # Contains an ASCII digit but only 15 bytes: fails the >= 16 guard.
            "Bearer a12345678901234",
            "Token a12345678901234",
            "Basic a12345678901234",
            # Masked bare schemes are fixed-point identities (3 bytes, no digit).
            "Bearer ***",
            "Token ***",
            "Basic ***",
        ]:
            assert scrub_log_text(text, AUTH) is text, text

    def test_bare_bearer_token_and_basic_credentials_mask_when_guarded(self) -> None:
        for text, expected in [
            ("Bearer a123456789012345", "Bearer ***"),
            ("Token ghp_0123456789abcdef", "Token ***"),
            ("Basic dXNlcjpwYXNzMTIzNDU2", "Basic ***"),
            ("basic\tdXNlcjpwYXNzMTIzNDU2", "basic\t***"),
            ("token 9944b09199c62bcf9418ad846dd0e4bb", "token ***"),
            ("Bearer Basic dXNlcjpwYXNzMTIzNDU2", "Bearer Basic ***"),
            ("Bearer Authorization: Bearer short", "Bearer Authorization: Bearer ***"),
            (f"Bearer {JWT_TOKEN}", "Bearer ***"),
        ]:
            assert scrub_log_text(text, AUTH) == expected, text
        # Bare Bearer <jwt> keeps the scheme verbatim before jwt_tokens runs.
        assert scrub_log_text(f"Bearer {JWT_TOKEN}", ["jwt_tokens", "auth_headers"]) == (
            "Bearer ***"
        )
        # Framed Authorization headers remain unconditional (short or no digit).
        for text, expected in [
            ("Authorization: Bearer short", "Authorization: Bearer ***"),
            ("Authorization: Token abcdefghijklmnop", "Authorization: Token ***"),
            ("Authorization: Basic short", "Authorization: Basic ***"),
        ]:
            assert scrub_log_text(text, AUTH) == expected, text
        # Word-glued heads and newline separators never fire.
        for text in [
            "aBearer a123456789012345",
            "xToken ghp_0123456789abcdef",
            "myBasic dXNlcjpwYXNzMTIzNDU2",
            "Token\nghp_0123456789abcdef",
            "Basic\ndXNlcjpwYXNzMTIzNDU2",
        ]:
            assert scrub_log_text(text, AUTH) is text, text

    def test_every_credential_in_a_mixed_line_is_masked(self) -> None:
        # An accepted value advances the cursor to its end, not past the next
        # candidate: rendered headers can carry several credentials on one line.
        text = (
            "Bearer a123456789012345 "
            "Authorization: Token short "
            "Basic dXNlcjpwYXNzMTIzNDU2"
        )
        expected = "Bearer *** Authorization: Token *** Basic ***"

        assert scrub_log_text(text, AUTH) == expected

    def test_an_already_composed_correlation_token_is_preserved(self) -> None:
        # The value is the redacted form `scrub_secrets` already emitted: the
        # header frame keeps it verbatim instead of masking it again.
        for token in (AWS_TOKEN, BEARER_TOKEN):
            text = f"Authorization: Bearer {token}"
            assert scrub_log_text(text, AUTH) is text, text

    def test_proxy_authorization_is_framed_behind_either_delimiter(self) -> None:
        # The flattened dump's underscore spelling and the wire's
        # hyphenated one are both caller credentials.
        for text, expected in [
            ("proxy_authorization: Bearer abc", "proxy_authorization: Bearer ***"),
            ("proxy_authorization=Bearer abc", "proxy_authorization=Bearer ***"),
            ("PROXY_AUTHORIZATION: Token abc", "PROXY_AUTHORIZATION: Token ***"),
            ('{"proxy_authorization": "Basic abc"}', '{"proxy_authorization": "Basic ***"}'),
            ("Proxy-Authorization: Bearer abc", "Proxy-Authorization: Bearer ***"),
            ("Proxy-Authorization=Bearer abc", "Proxy-Authorization=Bearer ***"),
            ("Authorization=Bearer abc", "Authorization=Bearer ***"),
            ("X-Authorization: Bearer abc", "X-Authorization: Bearer ***"),
        ]:
            assert scrub_log_text(text, AUTH) == expected, text
        # A name that is the tail of a longer one is not a frame.
        for text in [
            "my_proxy_authorization: Bearer abc",
            "my_authorization=Bearer abc",
            "x-proxy-authorization=Bearer abc",
            "x-proxy_authorization: Bearer abc",
        ]:
            assert scrub_log_text(text, AUTH) is text, text

    def test_a_named_eq_frame_stops_the_value_at_the_query_separator(self) -> None:
        # A `=`-delimited credential is one field of a flattened `key=value`
        # dump, so the next field is not value content; the `:` frame still
        # runs to the end of the line.
        for text, expected in [
            ("authorization=Bearer abc&next=1", "authorization=Bearer ***&next=1"),
            ("authorization=Bearer ***&next=1", "authorization=Bearer ***&next=1"),
            ("proxy_authorization=Token abc&next=1", "proxy_authorization=Token ***&next=1"),
            ("Authorization: Bearer abc&def", "Authorization: Bearer ***"),
        ]:
            assert scrub_log_text(text, AUTH) == expected, text
        # A masked `=` frame is a one-round value fixed point.
        once = scrub_log_text("authorization=Bearer abc&next=1", AUTH)
        assert scrub_log_text(once, AUTH) == once

    def test_named_frames_after_escaped_header_separators_are_scrubbed(self) -> None:
        # Flattened HTTP dumps use the same header-name boundary as the other
        # header lanes: an odd-backslash `\n`, `\r`, or `\t` is a separator.
        for text, expected in [
            (
                r"\nproxy_authorization: Bearer abc",
                r"\nproxy_authorization: Bearer ***",
            ),
            (
                r"\rProxy-Authorization=Basic abc",
                r"\rProxy-Authorization=Basic ***",
            ),
            (
                r"\tauthorization=Token abc&next=1",
                r"\tauthorization=Token ***&next=1",
            ),
        ]:
            assert scrub_log_text(text, AUTH) == expected, text

    def test_the_historical_authorization_colon_boundary_is_unchanged(self) -> None:
        # The historical `Authorization:` arm admits odd-backslash escaped line
        # breaks and tabs in flattened dumps while keeping `-` admitted
        # (`Proxy-Authorization:`, `X-Authorization:`) and rejecting even
        # backslashes and ordinary ASCII word prefixes.
        for text, expected in [
            (r"\nAuthorization: Bearer abc", r"\nAuthorization: Bearer ***"),
            (r"\rAuthorization: Bearer abc", r"\rAuthorization: Bearer ***"),
            (r"\tAuthorization: Bearer abc", r"\tAuthorization: Bearer ***"),
            ("X-Authorization: Bearer abc", "X-Authorization: Bearer ***"),
            ("Proxy-Authorization: Bearer abc", "Proxy-Authorization: Bearer ***"),
        ]:
            assert scrub_log_text(text, AUTH) == expected, text

        for text in (
            r"\\nAuthorization: Bearer abc",
            "my_authorization: Bearer abc",
        ):
            assert scrub_log_text(text, AUTH) is text, text

    def test_a_quoted_eq_value_keeps_ampersands_in_the_credential(self) -> None:
        # The query separator bounds only a bare value. Inside a quoted frame,
        # `&` is credential content and must not leave a suffix unmasked.
        for text, expected in [
            ('authorization="Bearer abc&def"', 'authorization="Bearer ***"'),
            ("authorization='Bearer abc&def'", "authorization='Bearer ***'"),
            (r'authorization=\"Bearer abc&def\"', r'authorization=\"Bearer ***\"'),
            ("curl -H 'authorization=Bearer abc&def'", "curl -H 'authorization=Bearer ***'"),
            (
                r'curl -H \"authorization=Bearer abc&def\"',
                r'curl -H \"authorization=Bearer ***\"',
            ),
        ]:
            assert scrub_log_text(text, AUTH) == expected, text


class TestBareBearer:
    """The opt-in bare-Bearer rule: a token-shaped ``Bearer <token>`` value
    masks as ``Bearer ***`` while standalone ``log:auth_headers`` keeps its
    existing non-PEM contract; when both are selected, both grammars scan the
    input and overlapping value spans are unioned before splicing."""

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # The strong shape (len >= 6, any scheme case): an ASCII digit,
            # a non-hyphen token punctuation byte, or internal mixed case.
            ("Bearer ab1234", "Bearer ***"),
            ("bearer ab1234", "bearer ***"),
            ("BEARER ab1234", "BEARER ***"),
            ("Bearer abc.def", "Bearer ***"),
            ("Bearer abc_def", "Bearer ***"),
            ("Bearer abc+def", "Bearer ***"),
            ("Bearer abc/def", "Bearer ***"),
            ("Bearer abcde=", "Bearer ***"),
            ("Bearer abcde==", "Bearer ***"),
            ("Bearer abc~de", "Bearer ***"),
            ("Bearer abCdef", "Bearer ***"),
            # The hyphenated shape (len >= 8, uppercase-B scheme).
            ("Bearer abcd-efg", "Bearer ***"),
            ("Bearer status-secret", "Bearer ***"),
            ("BEARER api-token", "BEARER ***"),
            # Only the value masks; the frame and any structural closer stay.
            ("curl -H 'Bearer status-secret'", "curl -H 'Bearer ***'"),
            ("(Bearer ab1234)", "(Bearer ***)"),
            ("Bearer ab1234, next", "Bearer ***, next"),
        ],
    )
    def test_token_shaped_values_mask_to_the_frame(self, text: str, expected: str) -> None:
        assert scrub_log_text(text, BARE_BEARER) == expected, text
        # One-round fixed point: the masked output never re-fires.
        assert scrub_log_text(expected, BARE_BEARER) == expected, text

    @pytest.mark.parametrize(
        "text",
        [
            # Lowercase hyphenated prose: the hyphenated lane needs the
            # uppercase-B scheme.
            "bearer non-transferable",
            "bearer co-signer",
            "bearer status-secret",
            "bearer abcd-efg",
            # A plain single word carries no shape tell.
            "Bearer secretword",
            "bearer secretword",
            # Below the strong floor, and below the hyphenated floor when the
            # hyphen is the only tell.
            "Bearer ab12",
            "Bearer ab-cd",
            "Bearer ab-cdef",
            # Digits and punctuation with no ASCII letter.
            "Bearer 123456",
            "Bearer 12-34-56-78",
            "Bearer ...",
            # Only `Bearer` opens this rule.
            "Token ab1234",
            "Basic ab1234",
            # Horizontal whitespace only: a newline is not a separator.
            "Bearer\nab1234",
            # A reserved `key:` anchor whose name must survive for
            # downstream rules.
            "Bearer Authorization: Bearer short",
            # No valid token run at all (the `***` fixed point included).
            "Bearer ***",
            "Bearer ",
            "Bearer",
            # Padding is trailing only, and the run before it is non-empty.
            "Bearer ab=cd",
            "Bearer =ab123",
            # Hyphens that no alphanumeric pair flanks.
            "Bearer -abcdefg",
            "Bearer abcdefg-",
            "Bearer ab--cdefg",
            # The left anchor blocks a mid-word scheme.
            "fooBearer ab1234",
            "abBearer ab1234",
            "_Bearer ab1234",
        ],
    )
    def test_prose_and_malformed_candidates_are_identity(self, text: str) -> None:
        assert scrub_log_text(text, BARE_BEARER) is text, text

    @pytest.mark.parametrize("closer", [",", ";", "'", '"', ")", "]", "}", ">"])
    def test_every_structural_closer_is_a_clean_right_boundary(self, closer: str) -> None:
        text = f"Bearer ab1234{closer}"

        assert scrub_log_text(text, BARE_BEARER) == f"Bearer ***{closer}"

    def test_a_rejected_candidate_never_consumes_a_later_credential(self) -> None:
        for text, expected in (
            (
                "Bearer Authorization: Bearer ab1234",
                "Bearer Authorization: Bearer ***",
            ),
            ("Bearer short Bearer ab1234", "Bearer short Bearer ***"),
            ("Bearer a:b Bearer ab1234", "Bearer a:b Bearer ***"),
        ):
            assert scrub_log_text(text, BARE_BEARER) == expected, text

    def test_the_auth_headers_contract_is_unchanged(self) -> None:
        # The pinned rule keeps its own verdict on every value it always
        # masked, and still spares what it always spared.
        for text, expected in (
            ("Authorization: Bearer short", "Authorization: Bearer ***"),
            ("Authorization: Bearer status-secret", "Authorization: Bearer ***"),
            ("Bearer a123456789012345", "Bearer ***"),
            ("Bearer ab1234", "Bearer ab1234"),
        ):
            assert scrub_log_text(text, AUTH) == expected, text

    def test_combined_with_auth_headers_in_one_pass(self) -> None:
        text = "Authorization: Bearer short Bearer ab1234"
        expected = "Authorization: Bearer *** Bearer ***"
        for rules in (
            ["auth_headers", "bare_bearer"],
            ["bare_bearer", "auth_headers"],
            ["auth_headers", "auth_headers", "bare_bearer"],
        ):
            assert scrub_log_text(text, rules) == expected, rules
        # `auth_headers` alone keeps leaving the short bare value alone.
        assert scrub_log_text(text, AUTH) == "Authorization: Bearer *** Bearer ab1234"

    @pytest.mark.parametrize(
        ("text", "auth_only", "bearer_only", "combined", "all_rules", "secret"),
        [
            (
                "Authorization: Bearer Bearer ab1234",
                "Authorization: Bearer *** ab1234",
                "Authorization: Bearer Bearer ***",
                "Authorization: Bearer *** ***",
                "Authorization: Bearer ***",
                "ab1234",
            ),
            (
                "Authorization: Token Bearer status-secret",
                "Authorization: Token *** status-secret",
                "Authorization: Token Bearer ***",
                "Authorization: Token *** ***",
                "Authorization: Token ***",
                "status-secret",
            ),
            (
                "Authorization: Basic Bearer ab1234",
                "Authorization: Basic *** ab1234",
                "Authorization: Basic Bearer ***",
                "Authorization: Basic *** ***",
                "Authorization: Basic ***",
                "ab1234",
            ),
            (
                "Authorization: Bearer Bearer\tab1234",
                "Authorization: Bearer ***\tab1234",
                "Authorization: Bearer Bearer\t***",
                "Authorization: Bearer ***\t***",
                "Authorization: Bearer ***",
                "ab1234",
            ),
            # A quoted value is one credential to the extended grammar, so
            # `LOG_RULES_ALL` masks the whole frame value rather than the two
            # separate Bearer tokens the bare lane alone would find.
            (
                '"Authorization": "Bearer Bearer ab1234"',
                '"Authorization": "Bearer *** ab1234"',
                '"Authorization": "Bearer Bearer ***"',
                '"Authorization": "Bearer *** ***"',
                '"Authorization": "Bearer ***"',
                "ab1234",
            ),
            (
                "'Authorization': 'Bearer Bearer status-secret'",
                "'Authorization': 'Bearer *** status-secret'",
                "'Authorization': 'Bearer Bearer ***'",
                "'Authorization': 'Bearer *** ***'",
                "'Authorization': 'Bearer ***'",
                "status-secret",
            ),
            (
                "Authorization: Bearer (Bearer ab1234)",
                "Authorization: Bearer ***)",
                "Authorization: Bearer (Bearer ***)",
                "Authorization: Bearer ***)",
                "Authorization: Bearer ***)",
                "ab1234",
            ),
            (
                "Authorization: Bearer Bearer Bearer ab1234",
                "Authorization: Bearer *** Bearer ab1234",
                "Authorization: Bearer Bearer Bearer ***",
                "Authorization: Bearer *** Bearer ***",
                "Authorization: Bearer ***",
                "ab1234",
            ),
            (
                "Bearer ab1234)abcdefghijklmnop",
                "Bearer ***",
                "Bearer ***)abcdefghijklmnop",
                "Bearer ***",
                "Bearer ***",
                "abcdefghijklmnop",
            ),
        ],
    )
    def test_doubled_schemes_and_wide_overlaps_stay_monotonic(
        self,
        text: str,
        auth_only: str,
        bearer_only: str,
        combined: str,
        all_rules: str,
        secret: str,
    ) -> None:
        # Adding `auth_headers` alongside `bare_bearer` (or moving to
        # `LOG_RULES_ALL`) must never weaken coverage: doubled-scheme headers
        # mask both the header value and the following bare-Bearer credential,
        # and overlapping matches keep the widest selected span across the
        # active auth lanes.
        assert scrub_log_text(text, AUTH) == auth_only, text
        assert scrub_log_text(text, BARE_BEARER) == bearer_only, text
        for rules in (
            ["auth_headers", "bare_bearer"],
            ["bare_bearer", "auth_headers"],
        ):
            out = scrub_log_text(text, rules)
            assert out == combined, (text, rules)
            assert secret not in out, (text, rules)
        out = scrub_log_text(text, LOG_RULES_ALL)
        assert out == all_rules, text
        assert secret not in out, text

    @pytest.mark.parametrize(
        ("text", "expected_all"),
        [
            ("Bearer access_token: secret123", "Bearer access_token: ***"),
            ("Bearer Set-Cookie: sid=secret123", "Bearer Set-Cookie: ***"),
            ("Bearer accessToken: secret123", "Bearer accessToken: ***"),
            ("Bearer Authorization: secret123", "Bearer Authorization: ***"),
            (
                "Bearer proxy_authorization: secret123",
                "Bearer proxy_authorization: ***",
            ),
            ("Bearer x-api-key: secret123", "Bearer x-api-key: ***"),
        ],
    )
    def test_colon_frames_preserve_keys_for_downstream_rules(
        self, text: str, expected_all: str
    ) -> None:
        # A reserved `key:` anchor stays outside the conditional colon
        # boundary, preserving the key/header name so downstream
        # `cookie_headers` and `oauth_tokens` mask the secret.
        assert scrub_log_text(text, BARE_BEARER) is text, text
        got_all = scrub_log_text(text, LOG_RULES_ALL)
        assert got_all == expected_all, text
        assert "secret123" not in got_all

    @pytest.mark.parametrize(
        "text",
        [
            # Guard 1: a spaced or quoted `=`/`:` keeps the key/header name.
            "Bearer access_token = val",
            "Bearer access_token : val",
            '{"Bearer access_token": "secret123"}',
            '{"Bearer access_token ": "secret123"}',
            '{"Bearer Set-Cookie": "sid=secret123"}',
            r'\"Bearer access_token\": \"secret123\"',
            # Guard 2: a reserved `=`-anchored credential key keeps its anchor.
            'Bearer access_token="my-real-oauth-secret-value"',
            'Bearer password="my-real-db-password"',
            'Bearer password=")secret"',
            "Bearer password=)secret",
            "Bearer password= mysecret",
            "Bearer access_token= ***",
            '"Bearer password=" my secret"',
            "Bearer password==>secret",
            "Bearer access_token==>secret",
            # Suffix-anchored and mixed/uppercase reserved keys keep their anchor.
            "Bearer db.access_token= SECRETVALUE",
            "Bearer svc/password= SECRETVALUE",
            "Bearer prod-sslpassword=\tSECRETVALUE",
            "Bearer prod-client_secret= SECRETVALUE",
            "Bearer x~id_token= SECRETVALUE",
            "Bearer a+pwd= SECRETVALUE",
            "Bearer .password= SECRETVALUE",
            "Bearer PASSWORD= SECRETVALUE",
            "Bearer Access_Token= SECRETVALUE",
            "Bearer CLIENTSECRET= SECRETVALUE",
            "Bearer db.ACCESS_TOKEN= SECRETVALUE",
            # Guard 3: a closing quote must end at a clean boundary; a
            # matching opening frame also accepts its enclosing outer quote.
            'WWW-Authenticate: Bearer realm="admin", error="invalid_token"',
            'Bearer realm=" admin"',
            'Bearer realm=""',
            # Even backslash parity before an opening quote is a plain quote, so
            # it does not pair with an escaped closer before an outer quote or content.
            r'\\"Bearer dG9rZW4=\""',
            r'\\"Bearer dG9rZW4=\" next',
            # The disclosed lexical boundary: an unframed quoted value reads as
            # `key="value"` and stays.
            'Bearer dG9rZW4=" next',
            # Guard 4: a spaced quote after the `=` is a spaced assignment.
            'Bearer abc.def= "val"',
            r'Bearer abc.def= \"val\"',
        ],
    )
    def test_assignment_anchors_and_frames_are_identity(self, text: str) -> None:
        # The bare lane must never overwrite an assignment anchor or a header
        # frame: that is what keeps it monotonic over LOG_RULES_DEFAULT.
        assert scrub_log_text(text, BARE_BEARER) is text, text

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # Guard 2 preserves a non-reserved padded token, ASCII-word-preceded
            # non-anchored names, and `&`-terminated empty assignments.
            ("Bearer dG9rZW4= next", "Bearer *** next"),
            ("Bearer dG9rZW4= rejected", "Bearer *** rejected"),
            ("Bearer dG9rZW4==>secret", "Bearer ***>secret"),
            ("Bearer myaccess_token= SECRETVALUE", "Bearer *** SECRETVALUE"),
            ("Bearer notpassword= SECRETVALUE", "Bearer *** SECRETVALUE"),
            ("Bearer db_password= SECRETVALUE", "Bearer *** SECRETVALUE"),
            ("Bearer password= &x=1", "Bearer *** &x=1"),
            ("Bearer db.access_token= &x=1", "Bearer *** &x=1"),
            # Guard 3's accepted frames: a framed padded token, an enclosing
            # outer quote, a structural closer, and the backing comma.
            ('"Bearer dG9rZW4=" next', '"Bearer ***" next'),
            (r'\\"Bearer dG9rZW4=" next', r'\\"Bearer ***" next'),
            (
                "curl -H 'Bearer dG9rZW4=' https://x",
                "curl -H 'Bearer ***' https://x",
            ),
            ('{"msg": "failed Bearer dG9rZW4="}', '{"msg": "failed Bearer ***"}'),
            (
                '{"msg": "failed Bearer dG9rZW4=" , "k": 1}',
                '{"msg": "failed Bearer ***" , "k": 1}',
            ),
            # The singly escaped repr/JSON frames the boundary set used to miss.
            (r'\"Bearer dG9rZW4=\"', r'\"Bearer ***\"'),
            (r"\'Bearer dG9rZW4=\'", r"\'Bearer ***\'"),
            (r'\"Bearer ab1234\"', r'\"Bearer ***\"'),
            ('\'"Bearer dG9rZW4="\'', '\'"Bearer ***"\''),
            ('"\\"Bearer dG9rZW4=\\""', '"\\"Bearer ***\\""'),
            # The shape guard still fires on a padded token whose padding is
            # token content.
            ("Bearer abcde=", "Bearer ***"),
        ],
    )
    def test_framed_and_padded_tokens_mask_cleanly(self, text: str, expected: str) -> None:
        assert scrub_log_text(text, BARE_BEARER) == expected, text
        # One-round fixed point: the masked output never re-fires.
        assert scrub_log_text(expected, BARE_BEARER) == expected, text

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                'Bearer access_token="my-real-oauth-secret-value"',
                'Bearer access_token="***"',
            ),
            ('Bearer password="my-real-db-password"', "Bearer password=***"),
            ('Bearer access_token = "secret123"', 'Bearer access_token = "***"'),
            (
                '{"Bearer access_token": "secret123"}',
                '{"Bearer access_token": "***"}',
            ),
            ("Bearer password= mysecret", "Bearer password= ***"),
            ("Bearer password=)secret", "Bearer password=***"),
            ("Bearer password==>secret", "Bearer password=***"),
            ("Bearer access_token==>secret", "Bearer access_token=***"),
            ("Bearer db.access_token= SECRETVALUE", "Bearer db.access_token= ***"),
            ("Bearer svc/password= SECRETVALUE", "Bearer svc/password= ***"),
            ("Bearer prod-sslpassword=\tSECRETVALUE", "Bearer prod-sslpassword=\t***"),
            ("Bearer PASSWORD= SECRETVALUE", "Bearer PASSWORD= ***"),
            ("Bearer db.ACCESS_TOKEN= SECRETVALUE", "Bearer db.ACCESS_TOKEN= ***"),
            (
                'WWW-Authenticate: Bearer realm="admin", error="invalid_token"',
                'WWW-Authenticate: Bearer realm="admin", error="invalid_token"',
            ),
        ],
    )
    def test_enabling_the_lane_never_un_redacts_the_default_chain(
        self, text: str, expected: str
    ) -> None:
        # 100% LOG_RULES_DEFAULT monotonicity: whatever the default chain
        # scrubs stays scrubbed once the opt-in lanes are added.
        assert scrub_log_text(text) == expected, text
        assert scrub_log_text(text, LOG_RULES_ALL) == expected, text

    def test_the_pass_runs_before_jwt_tokens(self) -> None:
        # A padded JWT masks whole under `bare_bearer` (its `=` is token
        # padding), while `jwt_tokens` alone stops before the `=`.
        padded = f"Bearer {JWT_TOKEN}="
        assert scrub_log_text(padded, JWT) == "Bearer ***="
        assert scrub_log_text(padded, ["bare_bearer", "jwt_tokens"]) == "Bearer ***"

    def test_the_rule_is_opt_in(self) -> None:
        text = "Bearer status-secret"
        assert scrub_log_text(text) is text
        assert scrub_log_text(text, AUTH) is text
        assert scrub_log_text(text, LOG_RULES_ALL) == "Bearer ***"
        assert scrub_log_text(text, BARE_BEARER) == "Bearer ***"
        assert "bare_bearer" not in LOG_RULES_DEFAULT
        assert "bare_bearer" in LOG_RULES_ALL

    def test_an_already_composed_correlation_token_is_preserved(self) -> None:
        for token in (AWS_TOKEN, SLACK_TOKEN, BEARER_TOKEN):
            text = f"Bearer {token}"
            assert scrub_log_text(text, BARE_BEARER) is text, text
        # A glued suffix is ordinary token material, so it still masks.
        assert scrub_log_text(f"Bearer {AWS_TOKEN}secret", BARE_BEARER) == "Bearer ***"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # The reported shapes: a credential followed by punctuation, or by
            # a phrase-closing colon, used to survive in the clear.
            (
                "upstream said Bearer abc123secret: token expired",
                "upstream said Bearer ***: token expired",
            ),
            ("retry with Bearer abc123secret!", "retry with Bearer ***!"),
            ("Bearer abc123secret#", "Bearer ***#"),
            (
                "callback url=https://api.test/cb?auth=Bearer abc123secret&",
                "callback url=https://api.test/cb?auth=Bearer ***&",
            ),
            # Every other admitted delimiter.
            ("Bearer abc123secret?", "Bearer ***?"),
            ("Bearer abc123secret|", "Bearer ***|"),
            ("Bearer abc123secret&next=1", "Bearer ***&next=1"),
            # A direct `:` ends the phrase before end of text, real whitespace,
            # and each literal escaped whitespace spelling.
            ("Bearer abc123secret:", "Bearer ***:"),
            ("Bearer abc123secret: ", "Bearer ***: "),
            ("Bearer abc123secret:\t", "Bearer ***:\t"),
            ("Bearer abc123secret:\n", "Bearer ***:\n"),
            ("Bearer abc123secret:\\n", "Bearer ***:\\n"),
            ("Bearer abc123secret\\n", "Bearer ***\\n"),
            ("Bearer abc123secret\\r", "Bearer ***\\r"),
            ("Bearer abc123secret\\t", "Bearer ***\\t"),
            # A padded run is never a key anchor, so its colon needs no check.
            ("Bearer YWJjMTIz==:", "Bearer ***:"),
            ("Bearer YWJjMTIz==: expired", "Bearer ***: expired"),
            ("Bearer YWJjMTIz==!", "Bearer ***!"),
            # Repeated punctuation, framed quotes, and an embedded sentence.
            ("Bearer abc123secret!!", "Bearer ***!!"),
            ('"Bearer abc123secret"!', '"Bearer ***"!'),
            ('"Bearer abc123secret"&k=v', '"Bearer ***"&k=v'),
            ("'Bearer abc123secret'#frag", "'Bearer ***'#frag"),
            (r'\"Bearer abc123secret\"\n', r'\"Bearer ***\"\n'),
            (
                '{"msg": "retry with Bearer abc123secret!"}',
                '{"msg": "retry with Bearer ***!"}',
            ),
        ],
    )
    def test_punctuation_and_escaped_whitespace_delimiters_mask_the_token(
        self, text: str, expected: str
    ) -> None:
        for rules in (BARE_BEARER, BARE_BEARER_STRICT):
            assert scrub_log_text(text, rules) == expected, (text, rules)
            assert scrub_log_text(expected, rules) == expected, (text, rules)
        # `LOG_RULES_ALL` layers the query and header lanes on top, so its exact
        # value is pinned below; here it only has to leave no secret behind.
        got_all = scrub_log_text(text, LOG_RULES_ALL)
        assert "abc123secret" not in got_all, (text, got_all)
        assert "YWJjMTIz" not in got_all, (text, got_all)

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "upstream said Bearer abc123secret: token expired",
                "upstream said Bearer ***: token expired",
            ),
            ("retry with Bearer abc123secret!", "retry with Bearer ***!"),
            ("Bearer abc123secret#", "Bearer ***#"),
            (
                "callback url=https://api.test/cb?auth=Bearer abc123secret&",
                "callback url=https://api.test/cb?auth=*** ***&",
            ),
        ],
    )
    def test_reported_shapes_mask_exactly_under_the_full_preset(
        self, text: str, expected: str
    ) -> None:
        # Under `log:all` the query pass also masks the `?auth=` value once the
        # bare lane stops hiding it behind a surviving `Bearer` keyword.
        got = scrub_log_text(text, LOG_RULES_ALL)
        assert got == expected
        assert "abc123secret" not in got

    def test_the_widened_boundary_is_opt_in(self) -> None:
        # `LOG_RULES_DEFAULT` keeps its own pinned verdict. Its query grammar
        # stops a value at unencoded whitespace (RFC 3986 §3.4), so the
        # query-string shape still exposes the value until `bare_bearer` or the
        # `log:all` preset is selected; that boundary is documented, not this
        # lane's to move.
        for text, default_out in (
            ("retry with Bearer abc123secret!", "retry with Bearer abc123secret!"),
            ("Bearer abc123secret#", "Bearer abc123secret#"),
            (
                "callback url=https://api.test/cb?auth=Bearer abc123secret&",
                "callback url=https://api.test/cb?auth=*** abc123secret&",
            ),
        ):
            assert scrub_log_text(text) == default_out, text

    @pytest.mark.parametrize(
        "text",
        [
            # A colon inside token material is value content.
            "Bearer host123:8080",
            "Bearer https123://example.com",
            "Bearer user123:pass",
            'Bearer key123:"val"',
            "Bearer abc123secret:expired",
            '{"msg":"Bearer abc123secret:"}',
            # Reserved `key:` anchors keep their names instead of being
            # overwritten as token values.
            "Bearer Authorization: secret",
            "Bearer x-proxy-authorization: secret",
            "Bearer my-proxy-authorization: secret",
            "Bearer Set-Cookie: sid=secret",
            "Bearer x-api-key: secret",
            "Bearer access_token: secret",
            # Bytes the lane still rejects: an email, percent-encoding, a
            # pre-masked value, function/indexing/template syntax, a backtick,
            # and a general backslash.
            "Bearer abc123secret@example.com",
            "Bearer abc123secret%20bar",
            "Bearer ab1234***",
            "Bearer abc123secret(x)",
            "Bearer abc123secret[0]",
            "Bearer abc123secret{obj}",
            "Bearer abc123secret<tag>",
            "Bearer abc123secret$var",
            "Bearer abc123secret^caret",
            "Bearer realm=`cmd`",
            "Bearer abc123secret\\q",
            # An unframed challenge parameter keeps its delimiters.
            'Bearer realm="!admin"',
            'Bearer realm="#1"',
            'Bearer realm="&all"',
            r'Bearer realm="\nval"',
            # New post-quote delimiters still require a matching opening frame.
            r'Bearer abc123secret\"!',
            r'\"Bearer abc123secret\'\n',
        ],
    )
    def test_punctuation_does_not_widen_into_urls_keys_or_challenges(
        self, text: str
    ) -> None:
        for rules in (BARE_BEARER, BARE_BEARER_STRICT):
            assert scrub_log_text(text, rules) is text, (text, rules)

    def test_an_underscore_blocks_the_colon_anchor_boundary(self) -> None:
        # `x-proxy-authorization` keeps its name under the word-byte rule, but
        # the underscore spelling is not that name, so the run is a credential.
        for text, expected in (
            ("Bearer x-proxy_authorization: secret", "Bearer ***: secret"),
            ("Bearer my_authorization: secret", "Bearer ***: secret"),
        ):
            for rules in (BARE_BEARER, BARE_BEARER_STRICT):
                assert scrub_log_text(text, rules) == expected, (text, rules)

    def test_hyphenated_authorization_suffix_anchor_does_not_fabricate_a_credential_frame(
        self,
    ) -> None:
        # The historical `authorization` suffix keeps these anchors, but no
        # full-preset lane owns a plain value behind these hyphenated names.
        # Preserving an anchor must not be documented as masking its value.
        for text in (
            "Bearer x-proxy-authorization: secret",
            "Bearer my-proxy-authorization: secret",
            "Bearer foo-authorization: secret",
        ):
            for rules in (BARE_BEARER, BARE_BEARER_STRICT, LOG_RULES_ALL):
                assert scrub_log_text(text, rules) is text, (text, rules)

    @pytest.mark.parametrize(
        "text",
        [
            "Bearer abc123/pwd: value",
            "Bearer abc123/pw: value",
            "Bearer abc123-key: value",
        ],
        ids=["shared-query-name", "extended-query-name-pw", "extended-query-name-key"],
    )
    def test_query_parameter_suffixes_do_not_become_colon_anchors(
        self, text: str
    ) -> None:
        # Only the colon-anchored name tables reserve a `key:` frame. Treating
        # query names as colon anchors would suppress real credentials whose
        # token happens to end in one of these short suffixes.
        for rules in (BARE_BEARER, BARE_BEARER_STRICT):
            assert scrub_log_text(text, rules) == "Bearer ***: value", (text, rules)

    @pytest.mark.parametrize(
        ("text", "expected_all"),
        [
            # Admitting `!`/`?`/`#`/`|` must not regress the header names whose
            # `=`-anchored values `api_key_headers` and `auth_headers` scrub.
            ("Bearer x-api-key=!secret", "Bearer x-api-key=***"),
            ("Bearer api_key= secret", "Bearer api_key= ***"),
            ("Bearer authorization= secret", "Bearer authorization= ***"),
            ("Bearer password=!secret", "Bearer password=***"),
            ("Bearer x_goog_api_key=!secret", "Bearer x_goog_api_key=***"),
        ],
    )
    def test_header_eq_anchors_stay_monotonic_under_the_new_delimiters(
        self, text: str, expected_all: str
    ) -> None:
        got_all = scrub_log_text(text, LOG_RULES_ALL)
        assert got_all == expected_all, text
        assert "secret" not in got_all, text
        for rules in (BARE_BEARER, BARE_BEARER_STRICT):
            assert scrub_log_text(text, rules) is text, (text, rules)

    @pytest.mark.parametrize(
        "token",
        ["AKIA~d46f248e6407!", "AKIA~d46f248e6407&", "AKIA~d46f248e6407:"],
    )
    def test_a_punctuated_correlation_token_is_preserved(self, token: str) -> None:
        text = f"Bearer {token}"
        for rules in (BARE_BEARER, BARE_BEARER_STRICT):
            assert scrub_log_text(text, rules) is text, (text, rules)
        # `LOG_RULES_ALL`'s wider `auth_headers` arm masks the whole value.
        assert scrub_log_text(text, LOG_RULES_ALL) == "Bearer ***", text

    @pytest.mark.parametrize("delimiter", [":", "!", "?", "#", "&", "|", r"\n"])
    def test_a_punctuated_mask_is_a_one_round_fixed_point(self, delimiter: str) -> None:
        text = f"Bearer ***{delimiter}"
        for rules in (BARE_BEARER, BARE_BEARER_STRICT, LOG_RULES_ALL):
            assert scrub_log_text(text, rules) is text, (text, rules)


class TestBareBearerStrict:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("Bearer 1234567890", "Bearer ***"),
            ("Bearer SECRETTOKENVALUE", "Bearer ***"),
            ("Bearer abcdefghijklmnop", "Bearer ***"),
            ("Bearer terser", "Bearer ***"),
            ("Bearer 12345", "Bearer 12345"),
            ("Bearer 123456", "Bearer ***"),
            ("Bearer -----a", "Bearer ***"),
            # The shape floor carries one alphanumeric byte, so a
            # punctuation-only run stays visible.
            ("Bearer ------", "Bearer ------"),
            ("Bearer ......", "Bearer ......"),
        ],
    )
    def test_uniform_credentials_mask_and_punctuation_stays(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, BARE_BEARER_STRICT) == expected, text

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # A second `Bearer` is the inner token's scheme, not the credential.
            ("Bearer Bearer 1234567890", "Bearer Bearer ***"),
            ("Bearer bEaReR 1234567890", "Bearer bEaReR ***"),
            ("Bearer Bearer ***", "Bearer Bearer ***"),
        ],
    )
    def test_a_nested_scheme_keeps_its_word(self, text: str, expected: str) -> None:
        assert scrub_log_text(text, BARE_BEARER_STRICT) == expected, text

    @pytest.mark.parametrize(
        "text",
        [
            # Every `bare_bearer` guard is reused verbatim.
            "Bearer access_token= secret1234",
            'Bearer realm= "admin"',
            'WWW-Authenticate: Bearer realm="admin"',
            "Bearer access_token: secret",
            "Bearer Set-Cookie: sid=secret",
            "bearer of bad news",
        ],
    )
    def test_the_protocol_guards_and_prose_stay(self, text: str) -> None:
        assert scrub_log_text(text, BARE_BEARER_STRICT) is text, text

    def test_bare_bearer_alone_keeps_non_pem_behavior(self) -> None:
        # The strict shape is a separate named rule, never a parameter of the
        # pinned `log:bare_bearer` non-PEM contract.
        for text in ("Bearer 1234567890", "Bearer SECRETTOKENVALUE", "Bearer ------"):
            assert scrub_log_text(text, BARE_BEARER) is text, text
        assert scrub_log_text("Bearer SECRETTOKENVALUE", BARE_BEARER_STRICT) == "Bearer ***"

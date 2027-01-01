"""Auth anchor preservation and unknown-scheme frame remediation in log text.

Pinned by observable output: strict and legacy/extended auth lanes combined
with their owner lanes keep every owner anchor (API-key, cookie, and OAuth
key frames) across schemes, header spellings, delimiters, and quoted or
wrapped framings, each result pinned as an ``assert_anchor_fixed_point``
fixed point; and unknown-scheme credentials glued inside wrapper quotes
mask while their frame survives and the result stays a fixed point.

Documented literal by literal:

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
"""

from __future__ import annotations

import collections
import json

import pytest

from scrub_support import (
    API_KEY,
    AUTH,
    AUTH_EXTENDED,
    AUTH_STRICT,
    BARE_BEARER,
    BARE_BEARER_STRICT,
    COOKIE,
    OAUTH,
    SECRET_TOKENS,
)
from scrub_support import assert_anchor_fixed_point as _assert_anchor_fixed_point
from tors import (
    AUTH_HEADER_SCHEMES,
    LOG_RULES_ALL,
    LOG_RULES_DEFAULT,
    CompiledRedactor,
    Rule,
    scrub_log_text,
)

# Owner-valid anchor families whose owning lane must be selected alongside a
# non-strict auth lane for the anchor to survive.
_AUTH_ANCHOR_OWNER_RULES = ("api_key_headers", "cookie_headers", "oauth_tokens")
_AUTH_STRICT_COMBOS = (
    ("all", LOG_RULES_ALL),
    (
        "auth-and-strict-with-owners",
        ["auth_headers", "auth_headers_strict", *_AUTH_ANCHOR_OWNER_RULES],
    ),
    (
        "extended-and-strict-with-owners",
        ["auth_headers_extended", "auth_headers_strict", *_AUTH_ANCHOR_OWNER_RULES],
    ),
)
_AUTH_STRICT_COMBO_RULES = tuple(rules for _, rules in _AUTH_STRICT_COMBOS)
_AUTH_STRICT_COMBO_IDS = tuple(name for name, _ in _AUTH_STRICT_COMBOS)
_AUTH_HEADER_SPELLINGS = ("Authorization", "Proxy-Authorization", "proxy_authorization")
_API_KEY_HEADER_SPELLINGS = (
    "x-goog-api-key",
    "x_goog_api_key",
    "x-api-key",
    "x_api_key",
    "api-key",
    "api_key",
)
_OAUTH_KEY_SPELLINGS = (
    "client_assertion",
    "clientAssertion",
    "refresh_token",
    "client_secret",
    "refreshToken",
    "access_token",
    "clientSecret",
    "accessToken",
    "id_token",
    "idToken",
)
_MID_VALUE_PEM = "-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----"


class TestAuthAnchorPreservation:
    @pytest.mark.parametrize(
        "rules", _AUTH_STRICT_COMBO_RULES, ids=_AUTH_STRICT_COMBO_IDS
    )
    @pytest.mark.parametrize("scheme", AUTH_HEADER_SCHEMES, ids=AUTH_HEADER_SCHEMES)
    @pytest.mark.parametrize(
        ("tail", "expected_tail", "anchor", "secret"),
        [
            (
                "x-api-key: secret123",
                "x-api-key: ***",
                "x-api-key: ***",
                "secret123",
            ),
            (
                "Cookie: sid=secret123",
                "Cookie: ***",
                "Cookie: ***",
                "sid=secret123",
            ),
        ],
        ids=["api-key-anchor", "cookie-anchor"],
    )
    def test_strict_combos_preserve_owner_anchors_across_schemes(
        self,
        rules: list[str],
        scheme: str,
        tail: str,
        expected_tail: str,
        anchor: str,
        secret: str,
    ) -> None:
        text = f"Authorization: {scheme} {tail}"
        expected = f"Authorization: {scheme} {expected_tail}"
        _assert_anchor_fixed_point(
            text, rules, expected, anchor=anchor, secrets=(secret,)
        )

    @pytest.mark.parametrize(
        "rules", _AUTH_STRICT_COMBO_RULES, ids=_AUTH_STRICT_COMBO_IDS
    )
    @pytest.mark.parametrize(
        "name", _AUTH_HEADER_SPELLINGS, ids=_AUTH_HEADER_SPELLINGS
    )
    @pytest.mark.parametrize(
        ("text_template", "expected_template", "anchor"),
        [
            (
                "{name}: Bearer x-api-key: secret123",
                "{name}: Bearer x-api-key: ***",
                "x-api-key: ***",
            ),
            (
                "{name}=Bearer x-api-key: secret123&next=1",
                "{name}=Bearer x-api-key: ***&next=1",
                "x-api-key: ***&next=1",
            ),
        ],
        ids=["colon-delimiter", "equals-field-tail"],
    )
    def test_header_names_and_delimiters_preserve_owner_anchors(
        self,
        rules: list[str],
        name: str,
        text_template: str,
        expected_template: str,
        anchor: str,
    ) -> None:
        _assert_anchor_fixed_point(
            text_template.format(name=name),
            rules,
            expected_template.format(name=name),
            anchor=anchor,
            secrets=("secret123",),
        )

    @pytest.mark.parametrize(
        "rules",
        [
            ["auth_headers", "api_key_headers"],
            ["auth_headers_extended", "api_key_headers"],
        ],
        ids=["legacy-combined", "extended-combined"],
    )
    def test_combined_lanes_preserve_api_key_anchor_before_quoted_tail(
        self, rules: list[str]
    ) -> None:
        # A nested api-key anchor opened after a rejected quote-frame closer
        # must stay with the API-key pass rather than being swallowed by the
        # auth lane's owner probe; the API-key pass then fails closed across
        # the quoted tail.
        text = 'Authorization:Bearer api-key:a)"&\' Authorization:Bearer "'
        expected = "Authorization:Bearer api-key:***"
        _assert_anchor_fixed_point(
            text,
            rules,
            expected,
            anchor="api-key:***",
            secrets=('a)"&', 'Authorization:Bearer "'),
        )
        redactor = CompiledRedactor(
            [Rule.builtin(name, f"log:{name}") for name in rules]
        )
        assert redactor.scrub(text) == expected
        assert redactor.scrub(expected) == expected

    @pytest.mark.parametrize(
        "rules", _AUTH_STRICT_COMBO_RULES, ids=_AUTH_STRICT_COMBO_IDS
    )
    @pytest.mark.parametrize(
        ("text", "expected", "anchor", "secret"),
        [
            (
                "Authorization: x-api-key : secret123",
                "Authorization: x-api-key : ***",
                "x-api-key : ***",
                "secret123",
            ),
            (
                "Authorization: access_token = secret123",
                "Authorization: access_token = ***",
                "access_token = ***",
                "secret123",
            ),
            (
                "Authorization: proxy_authorization : secret123",
                "Authorization: proxy_authorization : ***",
                "proxy_authorization : ***",
                "secret123",
            ),
            (
                "Authorization: Authorization: opaque_tok",
                "Authorization: Authorization: ***",
                "Authorization: Authorization: ***",
                "opaque_tok",
            ),
            (
                "Authorization: Bearer Authorization: opaque_tok",
                "Authorization: Bearer Authorization: ***",
                "Authorization: Bearer Authorization: ***",
                "opaque_tok",
            ),
        ],
        ids=[
            "spaced-api-key-anchor",
            "spaced-oauth-anchor",
            "spaced-proxy-authorization-anchor",
            "nested-authorization-anchor",
            "nested-bearer-authorization-anchor",
        ],
    )
    def test_spaced_and_nested_owner_anchors_are_preserved(
        self,
        rules: list[str],
        text: str,
        expected: str,
        anchor: str,
        secret: str,
    ) -> None:
        _assert_anchor_fixed_point(
            text, rules, expected, anchor=anchor, secrets=(secret,)
        )

    @pytest.mark.parametrize(
        "rules", _AUTH_STRICT_COMBO_RULES, ids=_AUTH_STRICT_COMBO_IDS
    )
    @pytest.mark.parametrize(
        "name", _API_KEY_HEADER_SPELLINGS, ids=_API_KEY_HEADER_SPELLINGS
    )
    @pytest.mark.parametrize(
        ("text_template", "expected_template"),
        [
            ("Authorization: {name}: secret123", "Authorization: {name}: ***"),
            ("Authorization: {name}=secret123", "Authorization: {name}=***"),
            (
                "Authorization: Bearer {name}: secret123",
                "Authorization: Bearer {name}: ***",
            ),
        ],
        ids=["header-colon", "header-equals", "after-scheme"],
    )
    def test_api_key_anchor_names_are_preserved(
        self,
        rules: list[str],
        name: str,
        text_template: str,
        expected_template: str,
    ) -> None:
        _assert_anchor_fixed_point(
            text_template.format(name=name),
            rules,
            expected_template.format(name=name),
            anchor=expected_template.format(name=name).split(" ", 1)[-1],
            secrets=("secret123",),
        )

    @pytest.mark.parametrize(
        "rules", _AUTH_STRICT_COMBO_RULES, ids=_AUTH_STRICT_COMBO_IDS
    )
    @pytest.mark.parametrize(
        "name", _OAUTH_KEY_SPELLINGS, ids=_OAUTH_KEY_SPELLINGS
    )
    @pytest.mark.parametrize(
        ("text_template", "expected_template"),
        [
            ("Authorization: {name}: secret123", "Authorization: {name}: ***"),
            ("Authorization: {name}=secret123", "Authorization: {name}=***"),
            (
                "Authorization: Bearer {name}: secret123",
                "Authorization: Bearer {name}: ***",
            ),
        ],
        ids=["header-colon", "header-equals", "after-scheme"],
    )
    def test_oauth_anchor_names_are_preserved(
        self,
        rules: list[str],
        name: str,
        text_template: str,
        expected_template: str,
    ) -> None:
        _assert_anchor_fixed_point(
            text_template.format(name=name),
            rules,
            expected_template.format(name=name),
            anchor=expected_template.format(name=name).split(" ", 1)[-1],
            secrets=("secret123",),
        )

    @pytest.mark.parametrize(
        "rules",
        [AUTH, AUTH_EXTENDED],
        ids=["auth-headers", "auth-headers-extended"],
    )
    @pytest.mark.parametrize(
        ("text", "secret"),
        [
            ("Authorization: Bearer Cookie:sid=secret123", "sid=secret123"),
            ("Authorization: Bearer access_token:secret123", "secret123"),
            ("Authorization: Bearer access_token=secret123", "secret123"),
            ("Authorization: Bearer x-api-key:secret123", "secret123"),
            ("Authorization: Bearer x-api-key=secret123", "secret123"),
            ("Authorization: Bearer Authorization=opaque_tok", "opaque_tok"),
        ],
        ids=[
            "cookie-colon",
            "oauth-colon",
            "oauth-equals",
            "api-key-colon",
            "api-key-equals",
            "nested-authorization",
        ],
    )
    def test_standalone_auth_lanes_keep_masking_anchor_shaped_values(
        self, rules: list[str], text: str, secret: str
    ) -> None:
        _assert_anchor_fixed_point(
            text, rules, "Authorization: Bearer ***", secrets=(secret,)
        )

    @pytest.mark.parametrize(
        ("text", "secret"),
        [
            ("Authorization: DPoP Cookie:sid=secret123", "sid=secret123"),
            ("Authorization: DPoP access_token:secret123", "secret123"),
            ("Authorization: DPoP x-api-key:secret123", "secret123"),
        ],
        ids=["cookie-colon", "oauth-colon", "api-key-colon"],
    )
    def test_standalone_extended_masks_anchor_shaped_values_after_dpop(
        self, text: str, secret: str
    ) -> None:
        _assert_anchor_fixed_point(
            text, AUTH_EXTENDED, "Authorization: DPoP ***", secrets=(secret,)
        )

    @pytest.mark.parametrize(
        ("text", "secret"),
        [
            ("Bearer Cookie:sid=secret123", "sid=secret123"),
            ("Bearer access_token:secret123", "secret123"),
            ("Bearer access_token=secret123", "secret123"),
        ],
        ids=["cookie-colon", "oauth-colon", "oauth-equals"],
    )
    def test_standalone_auth_headers_masks_bare_scheme_anchor_values(
        self, text: str, secret: str
    ) -> None:
        _assert_anchor_fixed_point(text, AUTH, "Bearer ***", secrets=(secret,))

    @pytest.mark.parametrize(
        ("rules", "text", "expected", "anchor", "secret"),
        [
            (
                [*AUTH, *COOKIE],
                "Authorization: Bearer Cookie:sid=secret123",
                "Authorization: Bearer Cookie:***",
                "Cookie:***",
                "sid=secret123",
            ),
            (
                [*AUTH, *OAUTH],
                "Authorization: Bearer access_token:secret123",
                "Authorization: Bearer access_token:***",
                "access_token:***",
                "secret123",
            ),
            (
                [*AUTH, *OAUTH],
                "Authorization: Bearer access_token=secret123",
                "Authorization: Bearer access_token=***",
                "access_token=***",
                "secret123",
            ),
            (
                [*AUTH, *API_KEY],
                "Authorization: Bearer x-api-key:secret123",
                "Authorization: Bearer x-api-key:***",
                "x-api-key:***",
                "secret123",
            ),
            (
                [*AUTH, *API_KEY],
                "Authorization: Bearer x-api-key=secret123",
                "Authorization: Bearer x-api-key=***",
                "x-api-key=***",
                "secret123",
            ),
            (
                [*AUTH_EXTENDED, *COOKIE],
                "Authorization: Bearer Cookie:sid=secret123",
                "Authorization: Bearer Cookie:***",
                "Cookie:***",
                "sid=secret123",
            ),
            (
                [*AUTH_EXTENDED, *OAUTH],
                "Authorization: Bearer access_token:secret123",
                "Authorization: Bearer access_token:***",
                "access_token:***",
                "secret123",
            ),
            (
                [*AUTH_EXTENDED, *API_KEY],
                "Authorization: Bearer x-api-key:secret123",
                "Authorization: Bearer x-api-key:***",
                "x-api-key:***",
                "secret123",
            ),
            (
                [*AUTH_EXTENDED, *COOKIE],
                "Authorization: DPoP Cookie:sid=secret123",
                "Authorization: DPoP Cookie:***",
                "Cookie:***",
                "sid=secret123",
            ),
            (
                [*AUTH_EXTENDED, *OAUTH],
                "Authorization: DPoP access_token:secret123",
                "Authorization: DPoP access_token:***",
                "access_token:***",
                "secret123",
            ),
            (
                [*AUTH_EXTENDED, *API_KEY],
                "Authorization: DPoP x-api-key:secret123",
                "Authorization: DPoP x-api-key:***",
                "x-api-key:***",
                "secret123",
            ),
            (
                [*AUTH, *COOKIE],
                "Bearer Cookie:sid=secret123",
                "Bearer Cookie:***",
                "Cookie:***",
                "sid=secret123",
            ),
            (
                [*AUTH, *OAUTH],
                "Bearer access_token:secret123",
                "Bearer access_token:***",
                "access_token:***",
                "secret123",
            ),
            (
                [*AUTH, *OAUTH],
                "Bearer access_token=secret123",
                "Bearer access_token=***",
                "access_token=***",
                "secret123",
            ),
        ],
        ids=[
            "auth-cookie-header",
            "auth-oauth-colon",
            "auth-oauth-equals",
            "auth-api-key-colon",
            "auth-api-key-equals",
            "extended-cookie-header",
            "extended-oauth-colon",
            "extended-api-key-colon",
            "extended-dpop-cookie",
            "extended-dpop-oauth",
            "extended-dpop-api-key",
            "auth-bare-cookie",
            "auth-bare-oauth-colon",
            "auth-bare-oauth-equals",
        ],
    )
    def test_adding_an_owning_lane_preserves_the_anchor_and_masks_the_secret(
        self,
        rules: list[str],
        text: str,
        expected: str,
        anchor: str,
        secret: str,
    ) -> None:
        _assert_anchor_fixed_point(
            text, rules, expected, anchor=anchor, secrets=(secret,)
        )

    @pytest.mark.parametrize(
        ("text", "expected", "anchor", "secrets"),
        [
            (
                "Authorization: Bearer Cookie: sid=secret123",
                "Authorization: Bearer Cookie: ***",
                "Cookie: ***",
                ("sid=secret123",),
            ),
            (
                "Authorization: Bearer Set-Cookie: sid=secret123",
                "Authorization: Bearer Set-Cookie: ***",
                "Set-Cookie: ***",
                ("sid=secret123",),
            ),
            (
                "Authorization: Bearer access_token : secret123",
                "Authorization: Bearer access_token : ***",
                "access_token : ***",
                ("secret123",),
            ),
            (
                "Authorization: Bearer access_token = secret123",
                "Authorization: Bearer access_token = ***",
                "access_token = ***",
                ("secret123",),
            ),
            (
                'Authorization: "Bearer Cookie: sid=secret123"',
                'Authorization: "Bearer Cookie: ***"',
                "Cookie: ***",
                ("sid=secret123",),
            ),
            (
                "Authorization: Bearer tok|Cookie: sid=secret123",
                "Authorization: Bearer ***|Cookie: ***",
                "|Cookie: ***",
                ("sid=secret123",),
            ),
            (
                "Authorization: Bearer x-api-key:secret123",
                "Authorization: Bearer ***",
                None,
                ("secret123",),
            ),
            (
                "Authorization: Bearer x-api-key=secret123",
                "Authorization: Bearer ***",
                None,
                ("secret123",),
            ),
            (
                "Authorization: Bearer Authorization=opaque_tok",
                "Authorization: Bearer ***",
                None,
                ("opaque_tok",),
            ),
        ],
        ids=[
            "cookie-spaced",
            "set-cookie-spaced",
            "oauth-spaced-colon",
            "oauth-spaced-equals",
            "quoted-cookie",
            "pipe-cookie",
            "unspaced-api-key-colon",
            "unspaced-api-key-equals",
            "nested-authorization-equals",
        ],
    )
    def test_default_chain_closes_owner_anchor_leaks_and_keeps_other_masks(
        self,
        text: str,
        expected: str,
        anchor: str | None,
        secrets: tuple[str, ...],
    ) -> None:
        _assert_anchor_fixed_point(
            text, LOG_RULES_DEFAULT, expected, anchor=anchor, secrets=secrets
        )

    def test_default_chain_preserves_a_mid_value_pem_header_and_redacts_the_body(
        self,
    ) -> None:
        text = f"Authorization: Bearer tok/{_MID_VALUE_PEM}"
        expected = "Authorization: Bearer ***"
        _assert_anchor_fixed_point(
            text,
            LOG_RULES_DEFAULT,
            expected,
            secrets=("tok/", "BODY", "-----BEGIN PRIVATE KEY-----"),
        )

    @pytest.mark.parametrize(
        ("text", "rules", "expected", "anchor", "secrets"),
        [
            (
                "Authorization: Bearer tok1234567890|x-api-key: secret123",
                LOG_RULES_ALL,
                "Authorization: Bearer ***|x-api-key: ***",
                "x-api-key: ***",
                ("tok1234567890", "secret123"),
            ),
            (
                "Authorization: Bearer Token tok1234567890|x-api-key: secret123",
                LOG_RULES_ALL,
                "Authorization: Bearer ***|x-api-key: ***",
                "x-api-key: ***",
                ("tok1234567890", "secret123"),
            ),
            (
                "Authorization: Bearer x-api-key=secret123, secret456",
                LOG_RULES_ALL,
                "Authorization: Bearer x-api-key=***",
                "x-api-key=***",
                ("secret123", "secret456"),
            ),
            (
                "Authorization: CustomScheme Bearer x-api-key=secret123, secret456",
                LOG_RULES_ALL,
                "Authorization: *** x-api-key=***",
                "x-api-key=***",
                ("secret123", "secret456"),
            ),
            (
                "Authorization: client_assertion = secret123",
                [*AUTH_EXTENDED, *OAUTH],
                "Authorization: client_assertion = ***",
                "client_assertion = ***",
                ("secret123",),
            ),
            (
                "Authorization: client_assertion = secret123",
                LOG_RULES_ALL,
                "Authorization: client_assertion = ***",
                "client_assertion = ***",
                ("secret123",),
            ),
            (
                "Authorization: proxy_authorization : secret123",
                LOG_RULES_ALL,
                "Authorization: proxy_authorization : ***",
                "proxy_authorization : ***",
                ("secret123",),
            ),
            (
                "Authorization: proxy_authorization : secret123",
                [*AUTH_EXTENDED, *AUTH_STRICT],
                "Authorization: proxy_authorization : ***",
                "proxy_authorization : ***",
                ("secret123",),
            ),
            (
                f"Authorization: tok1234567890/{_MID_VALUE_PEM}",
                LOG_RULES_ALL,
                "Authorization: ***",
                None,
                ("tok1234567890", "BODY"),
            ),
            (
                f"Authorization: abcdefghijklmnop1234/{_MID_VALUE_PEM}",
                AUTH_EXTENDED,
                f"Authorization: ***/{_MID_VALUE_PEM}",
                "-----BEGIN PRIVATE KEY-----",
                ("abcdefghijklmnop1234",),
            ),
            (
                f"Authorization: tok1234567890/{_MID_VALUE_PEM}",
                [*AUTH_EXTENDED, *SECRET_TOKENS],
                "Authorization: tok1234567890/***",
                "tok1234567890",
                ("BODY", "-----BEGIN PRIVATE KEY-----"),
            ),
        ],
        ids=[
            "pipe-api-key-anchor",
            "nested-token-pipe-api-key-anchor",
            "comma-tail-fails-closed",
            "custom-scheme-bearer-anchor",
            "extended-oauth-param-anchor",
            "all-oauth-param-anchor",
            "all-proxy-authorization-anchor",
            "extended-with-strict-proxy-authorization-anchor",
            "opaque-pem-under-all",
            "opaque-pem-clamped-and-revalidated",
            "opaque-pem-short-prefix-under-threshold",
        ],
    )
    def test_mid_value_anchors_and_opaque_auth_tokens_preserve_fixed_points(
        self,
        text: str,
        rules: collections.abc.Sequence[str],
        expected: str,
        anchor: str | None,
        secrets: tuple[str, ...],
    ) -> None:
        _assert_anchor_fixed_point(
            text, rules, expected, anchor=anchor, secrets=secrets
        )

    @pytest.mark.parametrize(
        ("rules", "text", "expected", "anchor"),
        [
            (
                LOG_RULES_ALL,
                "Authorization: Bearer ***Cookie: sid=secret123",
                "Authorization: Bearer ***Cookie: ***",
                "***Cookie: ***",
            ),
            (
                LOG_RULES_DEFAULT,
                "Authorization: Bearer ***Cookie: sid=secret123",
                "Authorization: Bearer ***Cookie: ***",
                "***Cookie: ***",
            ),
            (
                LOG_RULES_ALL,
                "**Cookie: sid=secret123",
                "**Cookie: ***",
                "**Cookie: ***",
            ),
            (
                LOG_RULES_ALL,
                "****Cookie: sid=secret123",
                "****Cookie: ***",
                "****Cookie: ***",
            ),
            (
                LOG_RULES_ALL,
                "***x-api-key: secret123",
                "***x-api-key: ***",
                "***x-api-key: ***",
            ),
        ],
        ids=[
            "all-redacted-prefix-before-cookie",
            "default-redacted-prefix-before-cookie",
            "double-star-cookie",
            "quad-star-cookie",
            "triple-star-api-key",
        ],
    )
    def test_redacted_prefix_before_an_anchor_never_grows_and_stays_fixed(
        self,
        rules: list[str],
        text: str,
        expected: str,
        anchor: str,
    ) -> None:
        out = _assert_anchor_fixed_point(
            text,
            rules,
            expected,
            anchor=anchor,
            secrets=("sid=secret123", "secret123") if "Cookie" in text else ("secret123",),
        )
        assert "*****" not in out, out

    def test_strict_lane_without_an_owner_fails_closed(self) -> None:
        for text, owner, expected, secret in (
            (
                "Authorization: Cookie: sid=secret123",
                COOKIE,
                "Authorization: ***",
                "sid=secret123",
            ),
            (
                "Authorization: Bearer x-api-key: secret123",
                API_KEY,
                "Authorization: Bearer ***",
                "secret123",
            ),
            (
                "Authorization: access_token = secret123",
                OAUTH,
                "Authorization: ***",
                "secret123",
            ),
        ):
            for rules in (AUTH_STRICT, ["auth_headers", "auth_headers_strict"]):
                assert scrub_log_text(text, rules) == expected, (text, rules)
            with_owner = scrub_log_text(text, [*AUTH_STRICT, *owner])
            assert secret not in with_owner
            assert "***" in with_owner
            assert scrub_log_text(with_owner, [*AUTH_STRICT, *owner]) == with_owner

    @pytest.mark.parametrize(
        ("text", "expected", "anchor", "secrets"),
        [
            (
                "X-Authorization: Bearer abc",
                "X-Authorization: Bearer ***",
                "X-Authorization: Bearer ",
                ("abc",),
            ),
            (
                "X-Authorization: Bearer x-api-key: secret123",
                "X-Authorization: Bearer x-api-key: ***",
                "x-api-key: ***",
                ("secret123",),
            ),
            (
                "Authorİzation: Bearer abc",
                "Authorİzation: Bearer ***",
                "Authorİzation: Bearer ",
                ("abc",),
            ),
            (
                "Authorızation: Bearer abc",
                "Authorızation: Bearer ***",
                "Authorızation: Bearer ",
                ("abc",),
            ),
            (
                "proxy_authorızation: Bearer abc",
                "proxy_authorızation: Bearer ***",
                "proxy_authorızation: Bearer ",
                ("abc",),
            ),
            (
                "Proxy-Authorization: Bearer x-api-key: secret123",
                "Proxy-Authorization: Bearer x-api-key: ***",
                "x-api-key: ***",
                ("secret123",),
            ),
            (
                "X-Authorization: Bearer abc|Authorization: Bearer opaque_tok",
                "X-Authorization: Bearer ***|Authorization: Bearer ***",
                "Authorization: Bearer ***",
                ("abc", "opaque_tok"),
            ),
            (
                "Bearer abcdefghijklmnop1|Authorization: Bearer opaque_tok",
                "Bearer ***|Authorization: Bearer ***",
                "Authorization: Bearer ***",
                ("abcdefghijklmnop1", "opaque_tok"),
            ),
            (
                "Bearer abcdefghijklmnop1|X-Authorization: Bearer opaque_tok",
                "Bearer ***|X-Authorization: Bearer ***",
                "X-Authorization: Bearer ***",
                ("abcdefghijklmnop1", "opaque_tok"),
            ),
            (
                "Bearer abcdefghijklmnop1|Authorİzation: Bearer opaque_tok",
                "Bearer ***|Authorİzation: Bearer ***",
                "Authorİzation: Bearer ***",
                ("abcdefghijklmnop1", "opaque_tok"),
            ),
            (
                "Authorization: Bearer *** Bearer 1234567890",
                "Authorization: Bearer *** Bearer ***",
                "Authorization: Bearer *** Bearer ***",
                ("1234567890",),
            ),
            (
                "Authorization: Bearer *** Token a123456789012345",
                "Authorization: Bearer *** Token ***",
                "Authorization: Bearer *** Token ***",
                ("a123456789012345",),
            ),
            (
                "bearer foo-bearer ab1234",
                "bearer *** ***",
                "bearer ",
                ("foo-bearer", "ab1234"),
            ),
            (
                "(Authorization: Bearer abcdef123456)",
                "(Authorization: Bearer ***)",
                "(Authorization: Bearer ***)",
                ("abcdef123456",),
            ),
            (
                "(Authorization: Bearer abcdef1234567890)",
                "(Authorization: Bearer ***)",
                "(Authorization: Bearer ***)",
                ("abcdef1234567890",),
            ),
            (
                "Bearer abcdef1234567890éAuthorization: Bearer opaque_tok",
                "Bearer ***éAuthorization: Bearer ***",
                "éAuthorization: Bearer ***",
                ("abcdef1234567890", "opaque_tok"),
            ),
            (
                "X-Authorization: Bearer abcdef1234567890éAuthorization: Bearer opaque_tok",
                "X-Authorization: Bearer ***éAuthorization: Bearer ***",
                "éAuthorization: Bearer ***",
                ("abcdef1234567890", "opaque_tok"),
            ),
            (
                "Bearer abc1éAuthorization: Bearer opaque_tok",
                "Bearer ***éAuthorization: Bearer ***",
                "Authorization: Bearer ***",
                ("opaque_tok",),
            ),
            (
                "Authorization: opaqueéCookie: sid=secret123",
                "Authorization: ***éCookie: ***",
                "éCookie: ***",
                ("sid=secret123",),
            ),
        ],
        ids=[
            "hyphen-prefixed-authorization",
            "hyphen-prefixed-anchor-preserved",
            "unicode-upper-i",
            "unicode-dotless-i",
            "unicode-proxy-authorization",
            "proxy-authorization-anchor-preserved",
            "hyphen-prefix-before-nested-authorization",
            "bare-bearer-before-nested-authorization",
            "bare-bearer-before-hyphen-prefixed-authorization",
            "bare-bearer-before-unicode-authorization",
            "trailing-standalone-bearer",
            "trailing-standalone-token",
            "independent-bare-bearer-lanes",
            "outer-closer-short",
            "outer-closer-long",
            "unicode-boundary-before-nested-authorization",
            "hyphen-unicode-boundary-before-nested-authorization",
            "short-bearer-before-unicode-nested-authorization",
            "unicode-boundary-before-cookie-anchor",
        ],
    )
    def test_legacy_unicode_and_outer_closer_behavior_under_all_rules(
        self,
        text: str,
        expected: str,
        anchor: str,
        secrets: tuple[str, ...],
    ) -> None:
        _assert_anchor_fixed_point(
            text, LOG_RULES_ALL, expected, anchor=anchor, secrets=secrets
        )

    @pytest.mark.parametrize(
        "header",
        [
            "X-Authorization",
            "X-Forwarded-Authorization",
            "Authorİzation",
            "Authorızation",
            "proxy_authorızation",
        ],
        ids=[
            "hyphen-prefixed",
            "forwarded-authorization",
            "unicode-upper-i",
            "unicode-dotless-i",
            "unicode-proxy-authorization",
        ],
    )
    def test_legacy_complement_preserves_a_following_legacy_header(
        self, header: str
    ) -> None:
        text = f"Bearer abcdefghijklmnop1|{header}: Bearer opaque_tok"
        expected = f"Bearer ***|{header}: Bearer ***"
        _assert_anchor_fixed_point(
            text,
            ["auth_headers", "auth_headers_strict"],
            expected,
            anchor=f"{header}: Bearer ***",
            secrets=("abcdefghijklmnop1", "opaque_tok"),
        )

    @pytest.mark.parametrize(
        ("text", "legacy_expected", "anchor"),
        [
            (
                "Authorization: Bearer X-Authorization: Basic secret123",
                "Authorization: Bearer X-Authorization: Basic ***",
                "X-Authorization: Basic ***",
            ),
            (
                "Authorization: Bearer Authorİzation: Basic secret123",
                "Authorization: Bearer Authorİzation: Basic ***",
                "Authorİzation: Basic ***",
            ),
            (
                "Authorization: Bearer X-Custom-Authorization: Basic secret123",
                "Authorization: Bearer X-Custom-Authorization: Basic ***",
                "X-Custom-Authorization: Basic ***",
            ),
        ],
        ids=[
            "nested-x-authorization",
            "nested-unicode-authorization",
            "nested-long-hyphen-authorization",
        ],
    )
    @pytest.mark.parametrize(
        "rules",
        [LOG_RULES_DEFAULT, AUTH],
        ids=["default", "auth-headers"],
    )
    def test_active_legacy_auth_headers_preserve_owner_valid_nested_anchors(
        self,
        rules: list[str],
        text: str,
        legacy_expected: str,
        anchor: str,
    ) -> None:
        _assert_anchor_fixed_point(
            text,
            rules,
            legacy_expected,
            anchor=anchor,
            secrets=("secret123",),
        )
        assert (
            scrub_log_text(text, LOG_RULES_ALL) == "Authorization: Bearer ***"
        )
        assert (
            scrub_log_text(text, AUTH_STRICT) == "Authorization: Bearer ***"
        )

    def test_canonical_nested_authorization_stays_in_the_strict_lane(self) -> None:
        text = "Authorization: Bearer Authorization: Basic secret123"
        expected = "Authorization: Bearer Authorization: Basic ***"
        for rules in (LOG_RULES_DEFAULT, LOG_RULES_ALL, AUTH):
            _assert_anchor_fixed_point(
                text, rules, expected, anchor="Authorization: Basic ***", secrets=("secret123",)
            )

    def test_nested_legacy_headers_without_a_legacy_scheme_fail_closed(self) -> None:
        for rules in (LOG_RULES_DEFAULT, AUTH):
            assert (
                scrub_log_text("Authorization: Bearer Authorization=opaque_tok", rules)
                == "Authorization: Bearer ***"
            )
            assert (
                scrub_log_text("Authorization: Bearer X-Authorization:opaque_tok", rules)
                == "Authorization: Bearer ***"
            )
        assert (
            scrub_log_text("Authorization: Bearer Authorization=opaque_tok", LOG_RULES_ALL)
            == "Authorization: Bearer Authorization=***"
        )
        assert (
            scrub_log_text("Authorization: Bearer X-Authorization:opaque_tok", LOG_RULES_ALL)
            == "Authorization: Bearer ***"
        )
        assert (
            scrub_log_text("Authorization: X-Authorization: opaque_tok", LOG_RULES_ALL)
            == "Authorization: ***"
        )
        assert (
            scrub_log_text("x-api-key: X-Authorization: opaque_tok", LOG_RULES_ALL)
            == "x-api-key: ***"
        )
        _assert_anchor_fixed_point(
            "x-api-key: X-Authorization: Basic secret123",
            LOG_RULES_ALL,
            "x-api-key: ***",
            secrets=("secret123",),
        )

    def test_word_glued_legacy_frames_do_not_act_as_anchors(self) -> None:
        glued_unicode = "Authorization: Bearer \\cAuthor\u0131zation=Basic Basic secret123"
        assert scrub_log_text(glued_unicode, LOG_RULES_ALL) == "Authorization: Bearer ***"
        glued_api = 'x-api-key: x\\cauthorization": Token Bearer secret123'
        for rules in ([*AUTH, *API_KEY], LOG_RULES_ALL):
            assert scrub_log_text(glued_api, rules) == "x-api-key: ***"

    def test_empty_wrapper_quoted_auth_header_does_not_suppress_legacy_complement(
        self,
    ) -> None:
        for text, expected in (
            ('"Authorization: "Basic secret123', '"Authorization: "Basic ***'),
            ('"Proxy-Authorization: "Basic secret123', '"Proxy-Authorization: "Basic ***'),
            ('"proxy_authorization: "Basic secret123', '"proxy_authorization: "Basic ***'),
            ('"Authorization= "Basic secret123', '"Authorization= "Basic ***'),
            ('\\"Authorization: \\"Basic secret123', '\\"Authorization: \\"Basic ***'),
            ("'Authorization: 'Basic secret123", "'Authorization: 'Basic ***"),
        ):
            for rules in (LOG_RULES_ALL, [*AUTH, *AUTH_STRICT]):
                out = scrub_log_text(text, rules)
                assert out == expected
                assert "secret123" not in out
                assert scrub_log_text(out, rules) == out

        nested_api = 'x-api-key: "Authorization: "Basic secret123'
        assert scrub_log_text(nested_api, LOG_RULES_ALL) == "x-api-key: ***"
        assert (
            scrub_log_text(nested_api, [*AUTH, *AUTH_STRICT])
            == 'x-api-key: "Authorization: "Basic ***'
        )

        for unchanged in (
            '{"msg": "Authorization: "}',
            '{"msg": "Authorization: "} Basic secret123',
        ):
            for rules in (LOG_RULES_ALL, [*AUTH, *AUTH_STRICT]):
                assert scrub_log_text(unchanged, rules) == unchanged

    @pytest.mark.parametrize(
        "rules",
        [BARE_BEARER, BARE_BEARER_STRICT],
        ids=["bare-bearer", "bare-bearer-strict"],
    )
    def test_bare_bearer_preserves_a_mid_value_pem_header(
        self, rules: list[str]
    ) -> None:
        text = f"Bearer abcdef123456/{_MID_VALUE_PEM}"
        expected = f"Bearer ***/{_MID_VALUE_PEM}"
        _assert_anchor_fixed_point(
            text,
            rules,
            expected,
            anchor="-----BEGIN PRIVATE KEY-----",
            secrets=("abcdef123456",),
        )

    @pytest.mark.parametrize(
        ("rules", "with_secret_owner"),
        [
            (BARE_BEARER, False),
            (BARE_BEARER_STRICT, False),
            ([*BARE_BEARER, *SECRET_TOKENS], True),
            ([*BARE_BEARER_STRICT, *SECRET_TOKENS], True),
            (LOG_RULES_ALL, True),
        ],
        ids=[
            "bare-bearer",
            "bare-bearer-strict",
            "bare-bearer-with-secrets",
            "bare-bearer-strict-with-secrets",
            "all",
        ],
    )
    def test_bare_bearer_preserves_a_mid_value_pem_header_after_token68_padding(
        self, rules: list[str], with_secret_owner: bool
    ) -> None:
        text = f"Bearer abcdef123456==/{_MID_VALUE_PEM}"
        expected = "Bearer ***/***" if with_secret_owner else f"Bearer ***/{_MID_VALUE_PEM}"
        _assert_anchor_fixed_point(
            text,
            rules,
            expected,
            anchor=None if with_secret_owner else "-----BEGIN PRIVATE KEY-----",
            secrets=("abcdef123456==", "BODY") if with_secret_owner else ("abcdef123456==",),
        )

    @pytest.mark.parametrize(
        "rules",
        [
            [*BARE_BEARER, *SECRET_TOKENS],
            [*BARE_BEARER_STRICT, *SECRET_TOKENS],
            LOG_RULES_ALL,
        ],
        ids=["bare-bearer-with-secrets", "bare-bearer-strict-with-secrets", "all"],
    )
    def test_bare_bearer_with_secret_tokens_redacts_the_mid_value_pem_body(
        self, rules: list[str]
    ) -> None:
        text = f"Bearer abcdef123456/{_MID_VALUE_PEM}"
        _assert_anchor_fixed_point(
            text, rules, "Bearer ***/***", secrets=("abcdef123456", "BODY")
        )

    def test_bare_bearer_rejects_a_short_prefix_before_a_mid_value_pem_header(
        self,
    ) -> None:
        text = f"Bearer abc/{_MID_VALUE_PEM}"
        _assert_anchor_fixed_point(
            text,
            [*BARE_BEARER, *SECRET_TOKENS],
            "Bearer abc/***",
            secrets=("BODY", "-----BEGIN PRIVATE KEY-----"),
        )

    @pytest.mark.parametrize(
        "rules", [AUTH, AUTH_EXTENDED], ids=["auth-headers", "auth-headers-extended"]
    )
    def test_auth_lanes_preserve_a_mid_value_pem_header(self, rules: list[str]) -> None:
        text = f"Authorization: Bearer tok1234567890/{_MID_VALUE_PEM}"
        expected = f"Authorization: Bearer ***/{_MID_VALUE_PEM}"
        _assert_anchor_fixed_point(
            text,
            rules,
            expected,
            anchor="-----BEGIN PRIVATE KEY-----",
            secrets=("tok1234567890",),
        )

    @pytest.mark.parametrize(
        "rules",
        [[*AUTH, *SECRET_TOKENS], [*AUTH_EXTENDED, *SECRET_TOKENS]],
        ids=["auth-headers-with-secrets", "auth-headers-extended-with-secrets"],
    )
    def test_auth_lanes_with_secret_tokens_redact_the_mid_value_pem_body(
        self, rules: list[str]
    ) -> None:
        text = f"Authorization: Bearer tok1234567890/{_MID_VALUE_PEM}"
        _assert_anchor_fixed_point(
            text, rules, "Authorization: Bearer ***", secrets=("tok1234567890", "BODY")
        )

    def test_extended_lane_preserves_a_mid_value_pem_header_after_a_short_prefix(
        self,
    ) -> None:
        text = f"Authorization: Bearer tok/{_MID_VALUE_PEM}"
        expected = f"Authorization: Bearer ***/{_MID_VALUE_PEM}"
        _assert_anchor_fixed_point(
            text,
            AUTH_EXTENDED,
            expected,
            anchor="-----BEGIN PRIVATE KEY-----",
            secrets=("tok/",),
        )

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "x-api-key: Authorization: Bearer abc sk_live_S3CRETMARK",
                "x-api-key: ***",
            ),
            (
                'Authorization: x-api-key: "" sk_live_S3CRETMARK',
                "Authorization: ***",
            ),
            (
                "x-api-key: Authorization: Bearer , sk_live_S3CRETMARK",
                "x-api-key: Authorization: Bearer ***",
            ),
            (
                "x-api-key: Authorization: Bearer abc, sk_live_S3CRETMARK",
                "x-api-key: ***",
            ),
            (
                'x-api-key: Authorization: "abc" sk_live_S3CRETMARK',
                "x-api-key: ***",
            ),
            (
                'Authorization: x-api-key: "abc" sk_live_S3CRETMARK',
                "Authorization: ***",
            ),
            (
                'x-api-key: x-api-key: "abc" sk_live_S3CRETMARK',
                "x-api-key: ***",
            ),
            (
                'x-api-key: Authorization: Bearer token="abc" sk_live_S3CRETMARK',
                "x-api-key: ***",
            ),
            (
                "x-api-key: x_api_key=abc&sk_live_S3CRETMARK",
                "x-api-key: ***",
            ),
        ],
    )
    def test_strict_and_api_key_anchor_handoffs_require_complete_coverage(
        self, text: str, expected: str
    ) -> None:
        _assert_anchor_fixed_point(
            text,
            LOG_RULES_ALL,
            expected,
            secrets=("S3CRETMARK",),
        )


def _span_pairs_for_rules(
    text: str, rules: str | collections.abc.Sequence[str] | None
) -> list[tuple[int, int]]:
    if rules is None:
        names = ("default",)
    elif isinstance(rules, str):
        names = (rules,)
    else:
        names = tuple(rules)
    redactor = CompiledRedactor(
        [Rule.builtin(name, f"log:{name}") for name in names]
    )
    return [(span["start"], span["end"]) for span in redactor.find_spans(text)]


class TestUnknownSchemeFrameRemediation:
    def test_glued_adjacent_wrapper_quotes_mask_unknown_scheme_credentials(
        self,
    ) -> None:
        cases = [
            (
                '"Authorization: "CustomScheme SECRETALPHA123"',
                [
                    (None, '"Authorization: "CustomScheme ***"', (30, 44)),
                    (AUTH, '"Authorization: "CustomScheme ***"', (30, 44)),
                    (
                        AUTH_EXTENDED,
                        '"Authorization: "CustomScheme ***"',
                        (30, 44),
                    ),
                    (
                        AUTH_STRICT,
                        '"Authorization: ***"',
                        (16, 44),
                    ),
                    (LOG_RULES_ALL, '"Authorization: ***"', (16, 44)),
                ],
            ),
            (
                '"X-Authorization: "CustomScheme SECRETALPHA123"',
                [
                    (
                        None,
                        '"X-Authorization: "CustomScheme ***"',
                        (32, 46),
                    ),
                    (
                        AUTH,
                        '"X-Authorization: "CustomScheme ***"',
                        (32, 46),
                    ),
                    (
                        AUTH_EXTENDED,
                        '"X-Authorization: "CustomScheme SECRETALPHA123"',
                        [],
                    ),
                    (
                        AUTH_STRICT,
                        '"X-Authorization: "CustomScheme SECRETALPHA123"',
                        [],
                    ),
                    (
                        LOG_RULES_ALL,
                        '"X-Authorization: "CustomScheme ***"',
                        (32, 46),
                    ),
                ],
            ),
        ]
        for text, lane_cases in cases:
            for rules, expected, spans in lane_cases:
                out = scrub_log_text(text, rules)
                assert out == expected, (text, rules, out)
                assert _span_pairs_for_rules(text, rules) == (
                    [spans] if spans else []
                ), (text, rules)
                if expected != text:
                    assert "SECRETALPHA123" not in out, (text, rules)
                assert scrub_log_text(out, rules) == out, (text, rules)

    def test_escaped_wrapper_unknown_scheme_credentials_mask_and_stay_fixed(
        self,
    ) -> None:
        for text, expected, spans in (
            (
                '\\"X-Authorization: \\"CustomScheme SECRETALPHA123',
                '\\"X-Authorization: \\"CustomScheme ***',
                [(34, 48)],
            ),
            (
                '\\"X-Authorization: \\"Basic SECRETALPHA123',
                '\\"X-Authorization: \\"Basic ***',
                [(27, 41)],
            ),
        ):
            for rules in (None, AUTH, LOG_RULES_ALL):
                out = scrub_log_text(text, rules)
                assert out == expected, (text, rules, out)
                assert _span_pairs_for_rules(text, rules) == spans, (text, rules)
                assert "SECRETALPHA123" not in out
                assert scrub_log_text(out, rules) == out
            for rules in (AUTH_EXTENDED, AUTH_STRICT):
                assert scrub_log_text(text, rules) == text, (text, rules)
                assert _span_pairs_for_rules(text, rules) == [], (text, rules)

    def test_plain_wrapper_escaped_value_quote_masks_unknown_scheme(self) -> None:
        text = '{"msg": "Authorization: \\"CustomScheme SECRET123\\""}'
        expected_non_strict = '{"msg": "Authorization: \\"CustomScheme ***\\""}'
        expected_strict = '{"msg": "Authorization: \\"***\\""}'
        for rules in (None, AUTH, AUTH_EXTENDED):
            out = scrub_log_text(text, rules)
            assert out == expected_non_strict, (rules, out)
            assert _span_pairs_for_rules(text, rules) == [(39, 48)], rules
            assert json.loads(out) == {"msg": 'Authorization: "CustomScheme ***"'}
            assert "SECRET123" not in out
            assert scrub_log_text(out, rules) == out
        for rules in (AUTH_STRICT, LOG_RULES_ALL):
            out = scrub_log_text(text, rules)
            assert out == expected_strict, (rules, out)
            assert _span_pairs_for_rules(text, rules) == [(26, 48)], rules
            assert "SECRET123" not in out
            assert scrub_log_text(out, rules) == out

        x_text = '{"msg": "X-Authorization: \\"CustomScheme SECRET123\\""}'
        for rules in (None, AUTH, LOG_RULES_ALL):
            out = scrub_log_text(x_text, rules)
            assert out == '{"msg": "X-Authorization: \\"CustomScheme ***\\""}', (
                rules,
                out,
            )
            assert _span_pairs_for_rules(x_text, rules) == [(41, 50)], rules
            assert scrub_log_text(out, rules) == out
        for rules in (AUTH_EXTENDED, AUTH_STRICT):
            out = scrub_log_text(x_text, rules)
            assert out == x_text, (rules, out)
            assert _span_pairs_for_rules(x_text, rules) == [], rules

        canonical = '{"msg": "Authorization: CustomScheme SECRET123"}'
        for rules, expected, spans in (
            (
                None,
                '{"msg": "Authorization: CustomScheme ***"}',
                [(37, 46)],
            ),
            (
                AUTH,
                '{"msg": "Authorization: CustomScheme ***"}',
                [(37, 46)],
            ),
            (
                AUTH_EXTENDED,
                '{"msg": "Authorization: CustomScheme ***"}',
                [(37, 46)],
            ),
            (AUTH_STRICT, '{"msg": "Authorization: ***"}', [(24, 46)]),
            (LOG_RULES_ALL, '{"msg": "Authorization: ***"}', [(24, 46)]),
        ):
            out = scrub_log_text(canonical, rules)
            assert out == expected, (rules, out)
            assert _span_pairs_for_rules(canonical, rules) == spans, rules
            assert scrub_log_text(out, rules) == out

    def test_clean_empty_wrappers_stay_unchanged(self) -> None:
        for text in (
            '{"msg": "Authorization: "}',
            '{"msg": "Authorization: "} Basic secret123',
        ):
            for rules in (AUTH, AUTH_EXTENDED, AUTH_STRICT, LOG_RULES_ALL):
                out = scrub_log_text(text, rules)
                assert out == text, (text, rules, out)
                assert _span_pairs_for_rules(text, rules) == [], (text, rules)

    def test_nested_strict_anchor_preserves_wrapper_quotes_across_lanes(self) -> None:
        text = 'X-Authorization: CustomScheme "Authorization": "SECRETALPHA123"'
        assert scrub_log_text(text, AUTH) == "X-Authorization: CustomScheme ***"
        assert _span_pairs_for_rules(text, AUTH) == [(30, 63)]
        expected = 'X-Authorization: CustomScheme "Authorization": "***"'
        for rules in (
            ["auth_headers", "auth_headers_strict"],
            LOG_RULES_ALL,
        ):
            out = scrub_log_text(text, rules)
            assert out == expected, (rules, out)
            assert _span_pairs_for_rules(text, rules) == [(48, 62)], rules
            assert "SECRETALPHA123" not in out
            assert scrub_log_text(out, rules) == out
        fixed = 'X-Authorization: CustomScheme "Authorization": "***"'
        for rules in (
            ["auth_headers", "auth_headers_strict"],
            LOG_RULES_ALL,
        ):
            assert scrub_log_text(fixed, rules) == fixed, rules
            assert _span_pairs_for_rules(fixed, rules) == [], rules

    @pytest.mark.parametrize(
        "prefix",
        [r"\nAuthorization: ", r"\rX-Authorization: ", r"\tProxy-Authorization: "],
        ids=["escaped-newline", "escaped-return", "escaped-tab"],
    )
    def test_legacy_effective_name_start_stops_before_escape_letter(
        self, prefix: str
    ) -> None:
        text = f"{prefix}CustomScheme SECRETALPHA123"
        for rules in (None, AUTH, LOG_RULES_ALL):
            out = scrub_log_text(text, rules)
            assert "SECRETALPHA123" not in out, (prefix, rules, out)
            assert scrub_log_text(out, rules) == out

    def test_known_table_membership_and_prefix_preservation_behavior(self) -> None:
        for rules in (None, AUTH):
            assert (
                scrub_log_text("Authorization: AWS4-HMAC-SHA256 tok123", rules)
                == "Authorization: AWS4-HMAC-SHA256 ***"
            ), rules
            assert (
                scrub_log_text("Authorization: ABCD4-HMAC-SHA256 tok123", rules)
                == "Authorization: ***"
            ), rules

    def test_known_escaped_wrapper_frames_mask_and_keep_escaped_openers(self) -> None:
        for scheme in ("Basic", "Bearer", "AWS4-HMAC-SHA256"):
            text = f'{{"msg": "Authorization: \\"{scheme} SECRET123\\""}}'
            for rules in (None, AUTH, AUTH_EXTENDED, AUTH_STRICT, LOG_RULES_ALL):
                out = scrub_log_text(text, rules)
                assert "SECRET123" not in out, (scheme, rules, out)
                assert scrub_log_text(out, rules) == out, (scheme, rules, out)
                json.loads(out)
                if scheme != "AWS4-HMAC-SHA256":
                    assert out == f'{{"msg": "Authorization: \\"{scheme} ***"}}', (
                        scheme,
                        rules,
                        out,
                    )
            if scheme == "AWS4-HMAC-SHA256":
                legacy_out = scrub_log_text(text, AUTH)
                assert legacy_out == (
                    '{"msg": "Authorization: \\"AWS4-HMAC-SHA256 ***\\""}'
                )
                assert _span_pairs_for_rules(text, AUTH) == [(43, 52)]
                for rules in (AUTH_EXTENDED, AUTH_STRICT, LOG_RULES_ALL):
                    out = scrub_log_text(text, rules)
                    assert out == (
                        '{"msg": "Authorization: \\"AWS4-HMAC-SHA256 ***"}'
                    ), (rules, out)
                    assert _span_pairs_for_rules(text, rules) == [(43, 54)]

    def test_plain_wrapper_escaped_quote_controls_pin_exact_spans(self) -> None:
        for text, secret_start, secret_end, strict_start in (
            (
                '{"msg": "Authorization: \\"CustomScheme SECRETALPHA123\\""}',
                39,
                53,
                26,
            ),
            (
                '{"msg": "X-Authorization: \\"CustomScheme SECRETALPHA123\\""}',
                41,
                55,
                41,
            ),
        ):
            is_x = "X-Authorization" in text
            for rules in (None, AUTH, AUTH_EXTENDED):
                if is_x and rules == AUTH_EXTENDED:
                    assert scrub_log_text(text, rules) == text
                    assert _span_pairs_for_rules(text, rules) == []
                    continue
                out = scrub_log_text(text, rules)
                assert "SECRETALPHA123" not in out, (rules, out)
                assert _span_pairs_for_rules(text, rules) == [
                    (secret_start, secret_end)
                ], rules
                assert scrub_log_text(out, rules) == out
            for rules in (AUTH_STRICT,):
                out = scrub_log_text(text, rules)
                if is_x:
                    assert out == text, (rules, out)
                    assert _span_pairs_for_rules(text, rules) == [], rules
                else:
                    assert "SECRETALPHA123" not in out
                    assert _span_pairs_for_rules(text, rules) == [
                        (strict_start, secret_end)
                    ], rules
                    assert scrub_log_text(out, rules) == out
            if is_x:
                out = scrub_log_text(text, LOG_RULES_ALL)
                assert "SECRETALPHA123" not in out
                assert _span_pairs_for_rules(text, LOG_RULES_ALL) == [
                    (secret_start, secret_end)
                ]
                assert scrub_log_text(out, LOG_RULES_ALL) == out
            else:
                out = scrub_log_text(text, LOG_RULES_ALL)
                assert _span_pairs_for_rules(text, LOG_RULES_ALL) == [
                    (strict_start, secret_end)
                ]
                assert scrub_log_text(out, LOG_RULES_ALL) == out

    @pytest.mark.parametrize(
        ("text", "strict_out", "strict_span", "auth_span"),
        [
            (
                'X-Authorization: CustomScheme "Authorization": "SECRETALPHA123"',
                'X-Authorization: CustomScheme "Authorization": "***"',
                (48, 62),
                (30, 63),
            ),
            (
                '"X-Authorization: CustomScheme "Authorization": "SECRETALPHA123""',
                '"X-Authorization: CustomScheme "Authorization": ***',
                (48, 65),
                (31, 64),
            ),
            (
                'X-Authorization: CustomScheme "Authorization": "SECRETALPHA123""',
                'X-Authorization: CustomScheme "Authorization": ***',
                (47, 64),
                (30, 63),
            ),
            (
                '"X-Authorization: CustomScheme "Authorization": "SECRETALPHA123"',
                '"X-Authorization: CustomScheme "Authorization": "***"',
                (49, 63),
                (31, 63),
            ),
            (
                "X-Authorization: CustomScheme 'Authorization': 'SECRETALPHA123'",
                "X-Authorization: CustomScheme 'Authorization': '***'",
                (48, 62),
                (30, 63),
            ),
            (
                'X-Authorization: Basic "Authorization": "SECRETALPHA123"',
                'X-Authorization: Basic "Authorization": "***"',
                (41, 55),
                (23, 56),
            ),
        ],
        ids=[
            "nested-canonical",
            "wrapped-trailing-quote-65",
            "trailing-quote-64",
            "wrapped-64",
            "single-quote",
            "known-outer-basic",
        ],
    )
    def test_nested_strict_anchor_quote_preservation_matrix(
        self,
        text: str,
        strict_out: str,
        strict_span: tuple[int, int],
        auth_span: tuple[int, int],
    ) -> None:
        assert scrub_log_text(text, AUTH) != strict_out
        assert _span_pairs_for_rules(text, AUTH) == [auth_span]
        for rules in (["auth_headers", "auth_headers_strict"], LOG_RULES_ALL):
            out = scrub_log_text(text, rules)
            assert out == strict_out, (text, rules, out)
            assert _span_pairs_for_rules(text, rules) == [strict_span], (
                text,
                rules,
            )
            assert "SECRETALPHA123" not in out, (text, rules)
            assert scrub_log_text(out, rules) == out, (text, rules)

    def test_nested_strict_anchor_quote_preservation_wrapped_and_proxy_shapes(
        self,
    ) -> None:
        cases = [
            (
                '{"msg": "X-Authorization: CustomScheme \\"Authorization\\": '
                '\\"SECRETALPHA123\\""}',
                '{"msg": "X-Authorization: CustomScheme \\"Authorization\\": '
                '\\"***\\""}',
                [(60, 74)],
            ),
            (
                'Error(\'X-Authorization: CustomScheme "Authorization": '
                '"SECRETALPHA123"\')',
                'Error(\'X-Authorization: CustomScheme "Authorization": "***"\')',
                [(55, 69)],
            ),
            (
                'Proxy-Authorization: CustomScheme "Authorization": '
                '"SECRETALPHA123"',
                "Proxy-Authorization: ***",
                [(21, 67)],
            ),
            (
                'proxy_authorization: CustomScheme "Authorization": '
                '"SECRETALPHA123"',
                "proxy_authorization: ***",
                [(21, 67)],
            ),
            (
                'proxy_authorization=CustomScheme "Authorization": '
                '"SECRETALPHA123"',
                "proxy_authorization=***",
                [(20, 66)],
            ),
            (
                'X-Authorization: CustomScheme "Proxy-Authorization": '
                '"SECRETALPHA123"',
                'X-Authorization: CustomScheme "Proxy-Authorization": "***"',
                [(54, 68)],
            ),
        ]
        for text, expected, spans in cases:
            for rules in (["auth_headers", "auth_headers_strict"], LOG_RULES_ALL):
                out = scrub_log_text(text, rules)
                assert out == expected, (text, rules, out)
                assert _span_pairs_for_rules(text, rules) == spans, (text, rules)
                assert "SECRETALPHA123" not in out
                assert scrub_log_text(out, rules) == out

    def test_nested_redacted_strict_anchor_is_a_one_round_fixed_point(self) -> None:
        for text in (
            'X-Authorization: CustomScheme "Authorization": "***"',
            'X-Authorization: Basic "Authorization": "***"',
            'X-Authorization: CustomScheme "Authorization": "***" tail',
            'X-Authorization: CustomScheme "Authorization": "Bearer~2cfeea2142b1"',
        ):
            for rules in (["auth_headers", "auth_headers_strict"], LOG_RULES_ALL):
                out = scrub_log_text(text, rules)
                assert out == text, (text, rules, out)
                assert _span_pairs_for_rules(text, rules) == [], (text, rules)
            one_round = CompiledRedactor(
                [
                    Rule.builtin("auth", "log:auth_headers"),
                    Rule.builtin("strict", "log:auth_headers_strict"),
                ],
                max_rounds=1,
            )
            assert one_round.scrub(text) == text

    def test_nested_strict_anchor_combined_folded_and_one_round_parity(self) -> None:
        shapes = [
            'X-Authorization: CustomScheme "Authorization": "SECRETALPHA123"',
            '"X-Authorization: CustomScheme "Authorization": "SECRETALPHA123""',
            '{"msg": "X-Authorization: CustomScheme \\"Authorization\\": '
            '\\"SECRETALPHA123\\""}',
        ]
        combined = CompiledRedactor(
            [
                Rule.builtin("auth", "log:auth_headers"),
                Rule.builtin("strict", "log:auth_headers_strict"),
            ],
            max_rounds=1,
        )
        for text in shapes:
            expected = scrub_log_text(text, LOG_RULES_ALL)
            assert combined.scrub(text) == expected
            assert combined.scrub(expected) == expected
            assert "******" not in expected
            assert combined.scrub_folded(
                text, mode="nfkc_default_ignorable"
            ) == expected
            folded_spans = [
                (span["start"], span["end"])
                for span in combined.find_spans_folded(
                    text, mode="nfkc_default_ignorable"
                )
            ]
            assert folded_spans == _span_pairs_for_rules(text, LOG_RULES_ALL), text

    def test_quoted_unknown_scheme_array_element_masks_and_stays_fixed(self) -> None:
        text = '{"authorization": ["CustomScheme \\"SECRET123\\""]}'
        for rules in (None, AUTH, AUTH_EXTENDED, AUTH_STRICT, LOG_RULES_ALL):
            out = scrub_log_text(text, rules)
            assert "SECRET123" not in out, (rules, out)
            assert scrub_log_text(out, rules) == out, (rules, out)

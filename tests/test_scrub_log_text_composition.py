"""Rule selection, canonical pass order, identity return, and the one-call
fixed point of ``scrub_log_text``.

Pinned by observable output: ``rules=None`` equals ``LOG_RULES_DEFAULT``
and non-string input raises; the canonical pass order composes across
lanes with fail-closed boundary claims; the ``rules`` parameter dedupes
and ignores caller order; bounded extraction walks terminate on
pathological sequences; identity return on non-firing inputs; one-call
fixed points absorb multi-round edits and fail closed at the round cap;
and argument boundaries stay total (lone surrogates are neutralized to
U+FFFD, non-string text raises ``TypeError``).

Documented literal by literal:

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

import collections.abc
import itertools
import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from scrub_support import (
    API_KEY,
    AUTH,
    COOKIE,
    JWT,
    JWT_TOKEN,
    LIBPQ,
    OAUTH,
    PG,
    PRESIGNED,
    URI_QUERY,
    URI_USER,
    assert_one_round_stable,
    one_round_redactor,
)
from tors import LOG_RULES_ALL, LOG_RULES_DEFAULT, scrub_log_text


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

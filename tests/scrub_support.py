"""Shared published vocabulary and assertion helpers for the scrub test suites.

The vocabulary constants are the published credential spellings. Every
constant except ``EXTENDED_RULE_NAMES`` is ordered lexicographically so it
never encodes a scanner's internal regex alternation order;
``EXTENDED_RULE_NAMES`` preserves its published grouping and order. The
helpers assert observable contracts through the public ``tors`` surface and
keep single-lane or preset one-shot checks distinct from multi-rule
selections.
"""

from __future__ import annotations

from collections.abc import Sequence

import tors
from tors import CompiledRedactor, RedactorSpan

API_KEY_HEADER_NAMES: tuple[str, ...] = (
    "api-key",
    "api_key",
    "x-api-key",
    "x-goog-api-key",
    "x_api_key",
    "x_goog_api_key",
)
OAUTH_KEY_NAMES: tuple[str, ...] = (
    "accessToken",
    "access_token",
    "clientAssertion",
    "clientSecret",
    "client_assertion",
    "client_secret",
    "idToken",
    "id_token",
    "refreshToken",
    "refresh_token",
)
AUTH_HEADER_NAMES: tuple[str, ...] = (
    "authorization",
    "proxy-authorization",
    "proxy_authorization",
)
CRED_PARAM_NAMES: tuple[str, ...] = (
    "aws_secret_access_key",
    "passphrase",
    "passwd",
    "password",
    "pwd",
    "sslpassword",
)
CRED_PARAM_NAMES_EXTENDED: tuple[str, ...] = (
    "access_key",
    "access_token",
    "account_key",
    "api_key",
    "apikey",
    "auth",
    "auth_token",
    "aws_secret_access_key",
    "aws_session_token",
    "bearer_token",
    "client_assertion",
    "client_secret",
    "key",
    "oauth_token",
    "passkey",
    "passphrase",
    "passwd",
    "password",
    "private_key",
    "pw",
    "pwd",
    "refresh_token",
    "sas_token",
    "secret",
    "secret_access_key",
    "secret_key",
    "session_token",
    "shared_key",
    "sig",
    "signing_secret",
    "sslpassword",
    "token",
    "webhook_secret",
)

# The extended credential-key set's names (the uri_query_creds_extended
# rule), one spelling for the per-name vectors and the completeness lanes
# below (src/scrub_impl/names.rs carries the sources and the judicious cuts;
# the evidenced `_token` trio — access_token, refresh_token, oauth_token —
# and the cloud, webhook, OAuth, and signing credential names joined the
# set in the closed-set widenings).
EXTENDED_RULE_NAMES: tuple[str, ...] = (
    "sig",
    "api_key",
    "apikey",
    "key",
    "access_key",
    "access_token",
    "refresh_token",
    "oauth_token",
    "sas_token",
    "token",
    "secret",
    "passkey",
    "auth",
    "pw",
    "aws_session_token",
    "secret_access_key",
    "client_assertion",
    "signing_secret",
    "webhook_secret",
    "client_secret",
    "session_token",
    "bearer_token",
    "private_key",
    "account_key",
    "secret_key",
    "shared_key",
    "auth_token",
)

# The named-rule selections the log-text suites share: each is the single
# lane (or pair) whose behaviour its owning module pins.
PG = ["pg_detail_lines"]
URI_USER = ["uri_userinfo"]
URI_USER_FULL = ["uri_userinfo_full"]
URI_USER_PASSWORDLESS = ["uri_userinfo_passwordless"]
URI_QUERY = ["uri_query_creds"]
URI_QUERY_BARE = ["uri_query_creds_bare"]
LIBPQ = ["libpq_conninfo_creds"]
AUTH = ["auth_headers"]
AUTH_EXTENDED = ["auth_headers_extended"]
AUTH_STRICT = ["auth_headers_strict"]
BARE_BEARER = ["bare_bearer"]
BARE_BEARER_STRICT = ["bare_bearer_strict"]
API_KEY = ["api_key_headers"]
COOKIE = ["cookie_headers"]
OAUTH = ["oauth_tokens"]
JWT = ["jwt_tokens"]
PRESIGNED = ["presigned_url_sigs"]
SECRET_TOKENS = ["secret_tokens"]

# A JWT the shape the segment grammar states: three base64url segments,
# each opened by the base64url spelling of `{"`.
JWT_TOKEN = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
    ".dozjgNryP4J3jVmNHc0FKW3YtV9"
)

# The composed correlation tokens `scrub_secrets` emits (`<head>~<12 lowercase
# hex>`), taken from the shapes the docs pin. A composed value is already the
# redacted form, so every value-masking rule must leave it alone.
AWS_TOKEN = "AKIA~d46f248e6407"
SLACK_TOKEN = "xoxb~10708077e3b8"

_PRESET_SELECTIONS: dict[str, tuple[str, str]] = {
    "default": ("log:default", "default"),
    "log:default": ("log:default", "default"),
    "all": ("log:all", "all"),
    "log:all": ("log:all", "all"),
}


def _single_selection(selection: str) -> tuple[str, str | list[str]]:
    if not isinstance(selection, str):
        raise TypeError(
            "one_round checks accept a single lane or preset name, not a "
            f"multi-rule selection: {selection!r}"
        )
    preset = _PRESET_SELECTIONS.get(selection)
    if preset is not None:
        return preset
    lane = selection.removeprefix("log:")
    if lane not in tors.LOG_RULES_ALL:
        accepted = ", ".join(("default", "all", *tors.LOG_RULES_ALL))
        raise ValueError(
            f"unknown lane or preset {selection!r}; accepted: {accepted}"
        )
    return f"log:{lane}", [lane]


def one_round_redactor(selection: str) -> CompiledRedactor:
    """Return a one-pass redactor for one log lane or a default/all preset."""
    builtin, _ = _single_selection(selection)
    replace = (
        tors.Replace.drop()
        if builtin == "log:pg_detail_lines"
        else tors.Replace.literal("***")
    )
    return CompiledRedactor(
        [tors.Rule.builtin("one_round", builtin, replace=replace)]
    )


def assert_fixed_point(
    text: str,
    rules: str | Sequence[str] | None = None,
    expected: str | None = None,
) -> str:
    """Assert ``scrub_log_text`` matches ``expected`` and is then a fixed point."""
    scrubbed = tors.scrub_log_text(text, rules)
    if expected is not None:
        assert scrubbed == expected, (
            f"scrub_log_text({text!r}, {rules!r}) = {scrubbed!r}, "
            f"expected {expected!r}"
        )
    again = tors.scrub_log_text(scrubbed, rules)
    assert again == scrubbed, (
        f"scrub_log_text is not a fixed point on {scrubbed!r} under {rules!r}: "
        f"got {again!r}"
    )
    return scrubbed


def assert_one_round_stable(
    text: str,
    selection: str,
    *,
    expected: str | None = None,
) -> str:
    """Assert a single lane or preset leaves converged scrub output unchanged."""
    _, rules = _single_selection(selection)
    converged = assert_fixed_point(text, rules, expected)
    redactor = one_round_redactor(selection)
    once = redactor.scrub(converged)
    assert once == converged, (
        f"one-round {selection!r} changed converged output {converged!r} to {once!r}"
    )
    return converged


def assert_anchor_fixed_point(
    text: str,
    rules: Sequence[str],
    expected: str,
    *,
    anchor: str | None = None,
    secrets: Sequence[str] = (),
) -> str:
    """Assert exact masking, model-free secret absence, anchor preservation,
    and two-call idempotency of the public call; return the scrubbed output."""
    if len(rules) == 1:
        out = assert_one_round_stable(text, rules[0], expected=expected)
    else:
        out = assert_fixed_point(text, rules, expected)
    if anchor is not None:
        assert anchor in out, (text, rules, anchor)
    for secret in secrets:
        assert secret not in out, (text, rules, secret)
    return out


def assert_span_splice(
    text: str,
    redactor: CompiledRedactor,
    *,
    replacement: str = "***",
) -> list[RedactorSpan]:
    """Assert span splicing matches ``scrub`` and the report agrees with both."""
    spans = redactor.find_spans(text)
    parts: list[str] = []
    cursor = 0
    for span in spans:
        start = span["start"]
        end = span["end"]
        assert cursor <= start < end <= len(text), (
            f"span {span!r} is empty, unordered, or out of bounds for {text!r}"
        )
        parts.append(text[cursor:start])
        parts.append(replacement)
        cursor = end
    parts.append(text[cursor:])
    spliced = "".join(parts)
    scrubbed = redactor.scrub(text)
    assert spliced == scrubbed, (
        f"splicing resolved spans with {replacement!r} gave {spliced!r}, "
        f"scrub gave {scrubbed!r}"
    )
    report = redactor.scrub_report(text)
    assert report["text"] == scrubbed, (
        f"scrub_report text {report['text']!r} differs from scrub {scrubbed!r}"
    )
    assert report["spans"] == spans, (
        f"scrub_report spans {report['spans']!r} differ from find_spans {spans!r}"
    )
    counts: dict[str, int] = {}
    for span in spans:
        rule = span["rule"]
        counts[rule] = counts.get(rule, 0) + 1
    assert report["counts"] == counts, (
        f"scrub_report counts {report['counts']!r} differ from span counts {counts!r}"
    )
    return spans

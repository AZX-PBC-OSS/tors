"""Contract gate for ``tors.scrub_log_text``: named-rule, GIL-free log and
exception-text scrubbing, pinned to the grammar definition it ships with
(``tests/reference.py``; the regex-backed rules' compiled patterns and the
hand-written Python reference scanners for ``cookie_headers`` and
``secret_tokens`` there are the definition and are differentially enforced
by ``tests/test_scrub_log_text_parity.py``).

What this gate pins, oracle-derived literal by literal:

- pg_detail_lines: real-newline DETAIL lines are deleted line-wise (the
  newline itself stays: a blank line is left behind, matching the source
  chain; CRLF's ``\\r`` is consumed with the line), ExceptionGroup gutters
  absorbed (``traceback.format_exception``'s ``| ``/``+ `` indentation, one
  layer per nesting level), and repr()-flattened ``\\nDETAIL:`` runs are
  consumed up to (not including) the escaped separator or the repr tail —
  a quote followed by the run of ``)``/``]`` closers ``repr()`` ends with
  (``')`` plain, ``')])`` inside an ExceptionGroup's list), preserving it.
  The lookahead's final bare ``$`` leg is fail-closed: an escaped DETAIL
  with no delimiter after it — no closing quote, or a quote with more text
  behind it — scrubs through end of line. A delimiter miss must delete more
  text, never less of the secret.
- uri_userinfo: ``scheme://user:password@host`` -> ``scheme://user:***@host``
  (empty username handled, password ends at the last ``@`` within the
  authority component, which ends at a hard terminator: ``/``, ``?``, ``#``,
  whitespace, or one of the unencoded framing characters ``" < > { } [ ]``;
  a log delimiter (``& ; , ' ( )``) also ends the authority before its first
  ``:``, which is what leaves a bare URL's following field intact;
  ``\\b`` word boundary before the scheme, including the
  Unicode cases where CPython's ``\\w`` and a naive Rust alphanumeric check
  disagree).
- uri_userinfo_full (opt-in): the same pass in its widest mode — the whole
  userinfo segment masks, ``scheme://***@host``, so passwordless
  ``scheme://token@host`` authorities mask too. Shares ONE pass with
  ``uri_userinfo`` (widest mode wins), and the escaped ``DETAIL:`` marker
  truncates the mask fail-closed only after a real userinfo candidate.
- uri_userinfo_passwordless (opt-in): a passwordless
  ``scheme://token@host`` authority masks its token (``scheme://***@host``)
  iff the userinfo-ending ``@`` sits past the authority start and no ``:``
  precedes it in the authority, so every ``user:password@host`` shape stays
  with ``uri_userinfo``. A canonical port glued to a ``key=`` field records
  the last ``@`` before that first colon as the userinfo end. Fused with
  ``uri_userinfo`` into one chain stage
  (independent scans, overlap union) when both are selected.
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
- uri_query_creds / uri_query_creds_extended / uri_query_creds_bare /
  libpq_conninfo_creds: the
  shared and extended credential connection
  parameters, ONE pass under four names (the anchor grammars and key sets
  of the live
  chain's single combined regex): ``[?&]name=value``, the libpq keyword
  form ``name[ \\t]*=[ \\t]*value`` (a non-``[A-Za-z0-9_]`` char, or text
  start, before the name), and, under the opt-in ``uri_query_creds_bare``
  name, the extended key set at byte 0 too. Names are the six shared
  credential parameters
  (``aws_secret_access_key``/``password``/``passphrase``/``passwd``/``pwd``/
  ``sslpassword``) matched
  CASE-INSENSITIVELY (0.7.0 matched exact lowercase and shipped every other
  casing's value verbatim); the value is a libpq single-quoted string
  (spaces, ``\\'``/``\\\\`` escapes, SQL's ``''`` doubling), a
  double-quoted string, or an unquoted token to whitespace/``&``
  — deliberately NOT stopping at ``@`` (0.7.0 did, leaving the tail of a
  password that legally carries one riding after the ``***``). Selecting
  any of the names (``rules=None`` included) runs the combined pass once,
  never two sequential substitutions.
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
import traceback

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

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

# The extended credential-key set's names (the uri_query_creds_extended
# rule), one spelling for the per-name vectors and the completeness lanes
# below (src/scrub_impl.rs carries the sources and the judicious cuts;
# the evidenced `_token` trio — access_token, refresh_token, oauth_token —
# and the cloud, webhook, OAuth, and signing credential names joined the
# set in the closed-set widenings).
EXTENDED_RULE_NAMES = (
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
_STRICT_ONE_SHOT = CompiledRedactor([Rule.builtin("strict", "log:auth_headers_strict")])
BARE_BEARER = ["bare_bearer"]
BARE_BEARER_STRICT = ["bare_bearer_strict"]
API_KEY = ["api_key_headers"]
COOKIE = ["cookie_headers"]
OAUTH = ["oauth_tokens"]
JWT = ["jwt_tokens"]
PRESIGNED = ["presigned_url_sigs"]
SECRET_TOKENS = ["secret_tokens"]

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


def _assert_anchor_fixed_point(
    text: str,
    rules: collections.abc.Sequence[str],
    expected: str,
    *,
    anchor: str | None = None,
    secrets: collections.abc.Sequence[str] = (),
) -> str:
    """Assert exact masking, model-free secret absence, anchor preservation,
    two-call idempotency of the public call, and one-round stability of the
    output via `reference_scrub_log_text_once(expected, rules)`; return the
    scrubbed output."""
    out = scrub_log_text(text, rules)
    assert out == expected, (text, rules)
    assert scrub_log_text(expected, rules) == expected, (text, rules)
    assert reference.reference_scrub_log_text_once(expected, rules) == expected, (
        text,
        rules,
    )
    if anchor is not None:
        assert anchor in out, (text, rules, anchor)
    for secret in secrets:
        assert secret not in out, (text, rules, secret)
    return out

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
BEARER_TOKEN = "Bearer~72035ff4e252"
SLACK_TOKEN = "xoxb~10708077e3b8"


class TestPgDetailLines:
    def test_detail_line_is_deleted_and_a_blank_line_is_left(self) -> None:
        assert scrub_log_text("duplicate key\nDETAIL:  Key (id)=(9) exists.") == "duplicate key\n"

    def test_crlf_detail_line_consumes_the_carriage_return(self) -> None:
        assert (
            scrub_log_text("duplicate key\r\nDETAIL:  Key (id)=(9) exists.\r\nHINT: x")
            == "duplicate key\r\n\nHINT: x"
        )

    def test_leading_spaces_and_tabs_are_part_of_the_line(self) -> None:
        assert scrub_log_text("\t DETAIL: v\nnext") == "\nnext"

    def test_every_detail_line_goes_hint_and_context_stay(self) -> None:
        assert (
            scrub_log_text("boom\nDETAIL: one\nHINT: keep\nCONTEXT: keep2\nDETAIL: two\nend")
            == "boom\n\nHINT: keep\nCONTEXT: keep2\n\nend"
        )

    def test_near_miss_names_are_not_detail_lines(self) -> None:
        text = "  DETAILX: v\ndetail: v\nDETAIL v\nnext"
        assert scrub_log_text(text) is text

    def test_detail_line_at_end_of_text_without_a_newline(self) -> None:
        assert scrub_log_text("x\nDETAIL: tail") == "x\n"

    def test_the_whole_line_to_EOL_goes_not_just_the_word(self) -> None:
        assert scrub_log_text("pre\nDETAIL: v and everything to EOL\nHINT: h") == "pre\n\nHINT: h"

    def test_a_correlation_token_does_not_exempt_a_detail_line(self) -> None:
        assert scrub_log_text(f"pre\nDETAIL: {AWS_TOKEN}\nnext", PG) == "pre\n\nnext"

    def test_detail_line_at_start_of_text(self) -> None:
        assert scrub_log_text("DETAIL: x\ny") == "\ny"


class TestPgDetailEscaped:
    def test_repr_run_consumes_to_the_closing_quote_and_keeps_it(self) -> None:
        assert (
            scrub_log_text("PostgresError('msg\\nDETAIL:  Key (id)=(9) exists.')")
            == "PostgresError('msg')"
        )

    def test_escaped_crlf_boundary_is_consumed_too(self) -> None:
        assert scrub_log_text("PostgresError('msg\\r\\nDETAIL: secret')") == "PostgresError('msg')"

    def test_consecutive_escaped_runs_each_terminate_the_previous(self) -> None:
        assert scrub_log_text("E('a\\nDETAIL: one\\nDETAIL: two')") == "E('a')"

    def test_interior_quotes_are_skipped_not_stopped_at(self) -> None:
        # The lazy run only stops at a quote the closing alternative can
        # accept (quote + optional `)` + whitespace + end of line); the
        # quotes inside the DETAIL payload do not satisfy it.
        assert scrub_log_text("E('a\\nDETAIL: Key (x)=('val') exists.')") == "E('a')"

    def test_a_real_tab_prefix_is_consumed_but_a_literal_backslash_t_is_not(self) -> None:
        # `[ \t]*` matches real tab bytes; the two-character `\t` sequence a
        # repr writes is a backslash, which is not in the class.
        assert scrub_log_text("E('a\\n\tDETAIL: v')") == "E('a')"
        text = "E('a\\n\\tDETAIL: v')"
        assert scrub_log_text(text) is text

    def test_the_exception_group_gutters_are_absorbed(self) -> None:
        # One `| `/`+ ` layer per ExceptionGroup nesting level in
        # traceback.format_exception's rendering; a non-DETAIL header line
        # through the same gutters stays.
        assert scrub_log_text("    +   | DETAIL: row-848") == ""
        assert scrub_log_text("  | DETAIL: v\nnext") == "\nnext"
        assert scrub_log_text("||DETAIL: v") == ""
        assert scrub_log_text("  | ExceptionGroup: x\n") == "  | ExceptionGroup: x\n"

    def test_real_exception_group_traceback_scrubs_detail_lines(self) -> None:
        # Independent anchor against live CPython `traceback.format_exception`
        # rendering for nested `ExceptionGroup`s (both real-newline lines and
        # `repr()`-flattened summaries).
        inner = ExceptionGroup(
            "inner",
            [RuntimeError("duplicate key\nDETAIL:  Key (email)=(alice@example.com) exists.")],
        )
        outer = ExceptionGroup("outer", [inner])
        rendered = "".join(traceback.format_exception(outer))
        assert "DETAIL:" in rendered
        assert "alice@example.com" in rendered
        scrubbed = scrub_log_text(rendered)
        assert "DETAIL:" not in scrubbed
        assert "alice@example.com" not in scrubbed
        assert "duplicate key" in scrubbed
        assert scrubbed == reference_scrub_log_text(rendered)
        # Also verify `repr(outer)` flattens and scrubs cleanly.
        flattened = repr(outer)
        assert "alice@example.com" in flattened
        scrubbed_repr = scrub_log_text(flattened)
        assert "alice@example.com" not in scrubbed_repr
        assert "DETAIL:" not in scrubbed_repr
        assert scrubbed_repr == reference_scrub_log_text(flattened)

    def test_no_terminator_is_fail_closed_through_end_of_line(self) -> None:
        # Fail-closed leg: a delimiter miss (no closing quote, no trailing
        # escaped newline) scrubs through end of line — a lookahead miss must
        # delete more text, never less of the secret.
        assert scrub_log_text("E('a\\nDETAIL: leaks") == "E('a"

    def test_real_newline_termination_is_fail_closed_too(self) -> None:
        # The other 0.7.0-pinned non-match, subsumed by the same leg: the
        # run scrubs to the line's end, the newline itself stays.
        assert scrub_log_text("E('a\\nDETAIL: leaks\nnext line") == "E('a\nnext line"

    def test_a_quote_not_at_end_of_line_is_not_a_terminator(self) -> None:
        # The run continues past a mid-line quote; with no closer-run at
        # EOL the fail-closed leg takes the line end.
        assert scrub_log_text("E('a\\nDETAIL: v')  tail") == "E('a"

    def test_the_nested_repr_closer_run_is_preserved(self) -> None:
        # `')])`: a quote plus the run of `)`/`]` closers an
        # ExceptionGroup's list rendering ends with — the run is kept, one
        # more `])` per nesting level.
        assert scrub_log_text("E('m\\nDETAIL: v')])") == "E('m')])"
        assert scrub_log_text("E('m\\nDETAIL: v')])')") == "E('m')"
        # A `]` before the quote is payload, consumed.
        assert scrub_log_text("E('m\\nDETAIL: v]')") == "E('m')"

    def test_trailing_whitespace_after_the_quote_still_terminates(self) -> None:
        assert scrub_log_text("E('a\\nDETAIL: v')  \nnext") == "E('a')  \nnext"

    def test_quote_paren_then_real_newline_terminates(self) -> None:
        # `$` is MULTILINE: the closing alternative also fires right before
        # a real newline, which is what a repr line embedded in a rendered
        # traceback looks like.
        assert scrub_log_text("E('a\\nDETAIL: v')\nnext") == "E('a')\nnext"

    def test_repr_line_embedded_in_a_rendered_traceback(self) -> None:
        assert (
            scrub_log_text(
                "Traceback (most recent call last):\nJobError('dup\\nDETAIL: K=(v)')\nafter"
            )
            == "Traceback (most recent call last):\nJobError('dup')\nafter"
        )


class TestUriUserinfo:
    def test_basic_mask(self) -> None:
        assert scrub_log_text("postgresql://worker:hunter2@db/prod") == (
            "postgresql://worker:***@db/prod"
        )

    def test_empty_username_is_a_real_shape(self) -> None:
        assert scrub_log_text("postgresql://:SECRET@host/db") == "postgresql://:***@host/db"

    def test_empty_password_is_not_a_mask(self) -> None:
        text = "postgresql://user:@host/db"
        assert scrub_log_text(text) is text

    def test_password_ends_at_the_last_at_in_authority(self) -> None:
        # RFC 3986 §3.2.1: split authority userinfo at the last `@` before
        # a hard terminator or EOF so passwords containing unencoded `@`
        # (including leading `@`) are redacted whole without crossing the
        # authority boundary.
        assert scrub_log_text("a://u:p@ss@h") == "a://u:***@h"
        assert (
            scrub_log_text("postgresql://user:p@ss@host/db")
            == "postgresql://user:***@host/db"
        )
        assert (
            scrub_log_text("postgresql://user:@hunter2@host/db")
            == "postgresql://user:***@host/db"
        )
        assert (
            scrub_log_text("postgresql://user:@@host/db")
            == "postgresql://user:***@host/db"
        )
        assert (
            scrub_log_text("postgresql://:@SECRET@host/db")
            == "postgresql://:***@host/db"
        )
        assert (
            scrub_log_text("postgresql://user:pass@host/path/alice@example.com")
            == "postgresql://user:***@host/path/alice@example.com"
        )
        assert (
            scrub_log_text("postgresql://user:pass@host?email=alice@example.com")
            == "postgresql://user:***@host?email=alice@example.com"
        )
        assert (
            scrub_log_text("postgresql://user:pass@host#section@2")
            == "postgresql://user:***@host#section@2"
        )

    def test_colons_inside_the_password_stay_inside_the_mask(self) -> None:
        assert scrub_log_text("a://u:p:q@h") == "a://u:***@h"
        assert scrub_log_text("postgresql://user:p@ss:word@host") == "postgresql://user:***@host"

    def test_email_shaped_usernames_and_near_misses(self) -> None:
        assert (
            scrub_log_text("postgresql://user@contoso.com:pass@host/db")
            == "postgresql://user@contoso.com:***@host/db"
        )
        assert (
            scrub_log_text("postgresql://user@tenant:p@ss@host/db")
            == "postgresql://user@tenant:***@host/db"
        )
        # Near-misses: an email-shaped user without a password (`user@host:port`)
        # or `:`/`@` inside a query/fragment must stay untouched.
        for text in (
            "https://user@example.com:443",
            "http://a?b:c@d",
            "http://a#b:c@d",
            "https://example.com?note=mailto:alice@example.com",
        ):
            assert scrub_log_text(text) is text, text

    def test_scheme_grammar_letters_digits_plus_dot_dash(self) -> None:
        assert scrub_log_text("DB+sql-x.9://u:pw@h") == "DB+sql-x.9://u:***@h"

    def test_uppercase_ip_port_shape_masks_too(self) -> None:
        assert scrub_log_text("http://u:p@192.168.1.1:8080/x") == "http://u:***@192.168.1.1:8080/x"

    def test_a_run_starting_with_a_digit_has_no_letter_start(self) -> None:
        text = "1st://u:pw@h"
        assert scrub_log_text(text) is text

    def test_a_run_starting_with_a_dash_masks_from_the_first_letter(self) -> None:
        # The `\b` sits between `-` and `s`, so the match (and the mask)
        # starts at the letter; the dash is not part of the scheme.
        assert scrub_log_text("-st://u:pw@h") == "-st://u:***@h"

    def test_a_word_char_before_the_scheme_kills_the_boundary(self) -> None:
        for text in ("0https://u:pw@h", "\u00e9https://u:pw@h", "_https://u:pw@h"):
            assert scrub_log_text(text) is text, text

    def test_a_mark_before_the_scheme_is_not_a_word_char_in_python(self) -> None:
        # U+093E (a Devanagari vowel sign) and U+24B6 (circled capital A)
        # are Other_Alphabetic: CPython's `\w` (L* / N* / _) excludes them,
        # so the boundary exists and the mask fires — the class of input
        # where a naive Rust `is_alphanumeric` boundary check would
        # silently under-redact (see src/char_class_impl.rs's demote table).
        for mark in ("\u093e", "\u24b6"):
            assert scrub_log_text(f"{mark}https://u:pw@h") == f"{mark}https://u:***@h"

    def test_username_cannot_contain_authority_terminators_or_whitespace(self) -> None:
        # `/`, `?`, and `#` end the authority before the `:` the mask needs;
        # U+00A0 and U+001C are `\s` for the chain (Python's `\s` includes the
        # four file-separator controls U+001C..U+001F, which Rust's
        # `is_whitespace` does not — both pinned here through the class).
        for text in (
            "a://u/v:pw@h",
            "http://a?b:c@d",
            "http://a#b:c@d",
            "a://u\u00a0v:pw@h",
            "a://u\x1cv:pw@h",
        ):
            assert scrub_log_text(text) is text, text

    def test_password_cannot_contain_whitespace(self) -> None:
        for text in ("a://u:p\x1cq@h", "a://u:p\u00a0q@h"):
            assert scrub_log_text(text) is text, text

    def test_authority_terminators_stop_before_a_later_at(self) -> None:
        # `/`, `?`, and `#` end the authority component per RFC 3986 §3.2, so
        # an `@` in a path, query, or fragment cannot anchor userinfo; a second
        # valid URI later in the text still masks cleanly.
        for text in ("a://u:p://q@h", "a://u:p/q@h", "a://u:p?q@h", "a://u:p#q@h"):
            assert scrub_log_text(text) is text, text
        assert scrub_log_text("a://u:p@h://u2:p2@h2") == "a://u:***@h://u2:***@h2"
        assert scrub_log_text("a://u:abc://u2:p2@h2") == "a://u:abc://u2:***@h2"

    def test_no_at_after_the_password_means_no_mask(self) -> None:
        text = "a://u:pw host"
        assert scrub_log_text(text) is text

    @pytest.mark.parametrize(
        "text",
        [
            # A bare URL followed by a query, semicolon, or comma field, a
            # timestamped log line, and the framed JSON and repr spellings all
            # keep the field's `@` for the contact-email pass. Without a `:`
            # before the delimiter there is no password to mask.
            "url=https://example.test&email=ada@example.test",
            "url=https://example.test;email=ada@example.test",
            "url=https://example.test,email=ada@example.test",
            "https://example.test&email=ada@example.test",
            "url=https://example.test&ts=10:00:00&email=ada@example.test",
            "url=https://example.test;ts=10:00:00;email=ada@example.test",
            '{"url":"https://example.test","email":"ada@example.test"}',
            '{"url":"https://example.test:8080","email":"ada@example.test"}',
            "{'url':'https://example.test','email':'ada@example.test'}",
            "https://token&x@host",
            "a://user&name:pass@host",
            "a://user;name:pass@host",
            "a://user,name:pass@host",
            "a://u(x:y@h",
        ],
    )
    def test_a_log_delimiter_before_the_first_colon_ends_the_authority(
        self, text: str
    ) -> None:
        assert scrub_log_text(text, URI_USER) is text
        assert reference_scrub_log_text(text, URI_USER) == text

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # The password scan stops only at a hard terminator, so every RFC
            # 3986 sub-delimiter and an unencoded `@` redact whole.
            ("postgres://user:p&ss;w=d@host", "postgres://user:***@host"),
            ("postgres://user:p@ss&word@host", "postgres://user:***@host"),
            (
                "postgresql://user@contoso.com:p&ss@host",
                "postgresql://user@contoso.com:***@host",
            ),
            ("postgres://user:p'q,r(s)t@host", "postgres://user:***@host"),
            ("http://u:p@[::1]:8080/x", "http://u:***@[::1]:8080/x"),
            ("http://u:p@[::1]:8080&x=1", "http://u:***@[::1]:8080&x=1"),
        ],
    )
    def test_a_password_keeps_every_sub_delimiter_whole(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, URI_USER) == expected
        assert reference_scrub_log_text(text, URI_USER) == expected

    def test_an_ipv6_host_is_not_mistaken_for_userinfo(self) -> None:
        # Without an `@` the authority carries no credential, so the escaped
        # DETAIL run is all that fires and the bracketed host survives.
        detail = "https://[::1]:8080\\nDETAIL:x"
        assert scrub_log_text(detail) == "https://[::1]:8080"
        assert reference_scrub_log_text(detail) == "https://[::1]:8080"

    @pytest.mark.parametrize("field", ["&", ";", ","])
    @pytest.mark.parametrize(
        "origin",
        [
            "https://example.test:8080",
            "https://127.0.0.1:8080",
            "https://localhost:8080",
            "https://pg_primary:5432",
        ],
    )
    def test_a_ported_origin_stops_at_a_glued_log_field(
        self, origin: str, field: str
    ) -> None:
        # A canonical port followed immediately by `&`, `;`, or `,` and a
        # `key=` field is a URL with a glued log field, not a password: every
        # userinfo mode leaves the field's `@` for the contact-email pass.
        text = f"url={origin}{field}email=ada@example.test"
        for rules in (
            URI_USER,
            URI_USER_FULL,
            URI_USER_PASSWORDLESS,
            URI_USER + URI_USER_PASSWORDLESS,
        ):
            assert scrub_log_text(text, rules) is text, text
            assert reference_scrub_log_text(text, rules) == text, text
        assert scrub_log_text(text) is text, text
        assert scrub_log_text(text, LOG_RULES_ALL) is text, text

    def test_each_ported_origin_in_one_log_line_stops_at_its_own_field(self) -> None:
        text = (
            "first=https://one.test:8080&email=ada@example.test "
            "second=https://token@two.test:443;email=bob@example.test "
            "third=https://three.test:65535,email=carol@example.test"
        )
        assert scrub_log_text(text, URI_USER) is text
        assert reference_scrub_log_text(text, URI_USER) == text
        for rules in (URI_USER_FULL, URI_USER_PASSWORDLESS):
            expected = text.replace("https://token@two.test", "https://***@two.test")
            assert scrub_log_text(text, rules) == expected
            assert reference_scrub_log_text(text, rules) == expected

    @pytest.mark.parametrize("field", ["'", "(", ")"])
    def test_other_log_delimiters_after_a_port_keep_the_whole_mask(
        self, field: str
    ) -> None:
        # The post-port exception is deliberately narrower than the pre-colon
        # delimiter set. Treating a quote or parenthesis as the boundary here
        # would leave this port-shaped password and glued field unmasked.
        text = f"https://user:8080{field}key=value@host"
        assert scrub_log_text(text, URI_USER) == "https://user:***@host"
        assert reference_scrub_log_text(text, URI_USER) == "https://user:***@host"
        assert scrub_log_text(text, URI_USER_FULL) == "https://***@host"
        assert reference_scrub_log_text(text, URI_USER_FULL) == "https://***@host"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "url=https://exämple.test:8080&email=ada@example.test",
                "url=https://exämple.test:***@example.test",
            ),
            (
                "url=https://example.test:80٣&email=ada@example.test",
                "url=https://example.test:***@example.test",
            ),
            (
                "url=https://example.test:8080&emai٣l=ada@example.test",
                "url=https://example.test:***@example.test",
            ),
        ],
        ids=["non-ascii-host", "non-ascii-port", "non-ascii-key"],
    )
    def test_non_ascii_boundary_components_keep_the_whole_mask(
        self, text: str, expected: str
    ) -> None:
        # The grammar is ASCII-only even though Python's Unicode-aware character
        # predicates would accept these lookalikes in a naive oracle.
        assert scrub_log_text(text, URI_USER) == expected
        assert reference_scrub_log_text(text, URI_USER) == expected
        assert scrub_log_text(text, URI_USER_FULL) == "url=https://***@example.test"
        assert reference_scrub_log_text(text, URI_USER_FULL) == "url=https://***@example.test"

    @pytest.mark.parametrize(
        "text",
        [
            "url=https://example.test:8080&ts=10:00:00&email=ada@example.test",
            "url=https://example.test:8080&a=&email=ada@example.test",
            "url=https://example.test:8080&op==1&email=ada@example.test",
            "url=https://example.test:8080&_x=1&email=ada@example.test",
            "url=https://example.test:8080&a.b-c_d=1&email=ada@example.test",
        ],
    )
    def test_a_ported_origin_accepts_the_whole_key_context(self, text: str) -> None:
        # A timestamped middle field, an empty value, a doubled `=`, and every
        # accepted key character still read as a glued `key=` field.
        for rules in (
            URI_USER,
            URI_USER_FULL,
            URI_USER_PASSWORDLESS,
            URI_USER + URI_USER_PASSWORDLESS,
        ):
            assert scrub_log_text(text, rules) is text, text
            assert reference_scrub_log_text(text, rules) == text, text
        assert scrub_log_text(text) is text, text
        assert scrub_log_text(text, LOG_RULES_ALL) is text, text

    @pytest.mark.parametrize("port", ["1", "80", "443", "5432", "65535"])
    def test_a_canonical_port_is_part_of_the_glued_field_boundary(
        self, port: str
    ) -> None:
        text = f"url=https://example.test:{port}&email=ada@example.test"
        for rules in (URI_USER, URI_USER_FULL, URI_USER_PASSWORDLESS):
            assert scrub_log_text(text, rules) is text, text
            assert reference_scrub_log_text(text, rules) == text, text

    @pytest.mark.parametrize(
        "port", ["0", "00", "007", "08080", "65536", "99999", "100000"]
    )
    def test_a_password_shaped_port_keeps_the_whole_mask(self, port: str) -> None:
        # Zero, leading zeros, an out-of-range value, and a too-long run are
        # password bytes, not a canonical port, so the fail-closed mask stays.
        text = f"url=https://example.test:{port}&email=ada@example.test"
        expected = "url=https://example.test:***@example.test"
        assert scrub_log_text(text, URI_USER) == expected
        assert reference_scrub_log_text(text, URI_USER) == expected
        assert scrub_log_text(text, URI_USER_FULL) == "url=https://***@example.test"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "url=https://:8080&email=ada@example.test",
                "url=https://:***@example.test",
            ),
            (
                "url=https://user@:8080&email=ada@example.test",
                "url=https://user@:***@example.test",
            ),
            (
                "url=https://.:8080&email=ada@example.test",
                "url=https://.:***@example.test",
            ),
            (
                "url=https://-:8080&email=ada@example.test",
                "url=https://-:***@example.test",
            ),
            (
                "url=https://user+tag:8080&email=ada@example.test",
                "url=https://user+tag:***@example.test",
            ),
            (
                "url=https://a$b:8080&email=ada@example.test",
                "url=https://a$b:***@example.test",
            ),
            (
                "url=https://example.test:8080&=ada@example.test",
                "url=https://example.test:***@example.test",
            ),
            (
                "url=https://example.test:8080&1=2@host",
                "url=https://example.test:***@host",
            ),
            (
                "url=https://example.test:8080&ada@example.test",
                "url=https://example.test:***@example.test",
            ),
            ("https://user:8080@host", "https://user:***@host"),
        ],
        ids=[
            "empty-host",
            "empty-host-after-at",
            "dot-only-host",
            "dash-only-host",
            "plus-in-host",
            "dollar-in-host",
            "empty-key",
            "digit-led-key",
            "key-without-eq",
            "immediate-numeric-password",
        ],
    )
    def test_a_near_miss_keeps_the_fail_closed_whole_mask(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, URI_USER) == expected
        assert reference_scrub_log_text(text, URI_USER) == expected

    def test_a_ported_passworded_dsn_keeps_the_fail_closed_mask(self) -> None:
        # A ported passworded DSN matches the portless shape's outcome, so no
        # partial password is left behind.
        ported = "dsn=postgres://user:pass@db.internal:5432&email=ada@example.test"
        portless = "dsn=postgres://user:pass@db.internal&email=ada@example.test"
        want = "dsn=postgres://user:***@example.test"
        for text in (ported, portless):
            assert scrub_log_text(text, URI_USER) == want, text
            assert reference_scrub_log_text(text, URI_USER) == want, text
        assert scrub_log_text(ported, URI_USER_FULL) == "dsn=postgres://***@example.test"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("https://u:p@ss:8080&k=v@host", "https://u:***@host"),
            ("https://user:p@S3CRET:8080&k=v@host", "https://user:***@host"),
        ],
    )
    def test_a_password_carrying_at_stays_whole_masked(
        self, text: str, expected: str
    ) -> None:
        # The authority's first colon is followed by a letter, so the
        # canonical-port rule never arms and the password masks whole.
        assert scrub_log_text(text, URI_USER) == expected
        assert reference_scrub_log_text(text, URI_USER) == expected

    def test_a_port_shaped_password_reads_as_a_bare_origin(self) -> None:
        # Disclosed ambiguity: a password that is exactly a canonical port
        # followed by `&` and a `key=` is lexically a bare origin.
        text = "https://user:8080&email=ada@example.test"
        for rules in (URI_USER, URI_USER_FULL, URI_USER_PASSWORDLESS, LOG_RULES_ALL):
            assert scrub_log_text(text, rules) is text, text
        assert reference_scrub_log_text(text, URI_USER) == text
        encoded = "https://user:8080%26email=ada@example.test"
        want = "https://user:***@example.test"
        assert scrub_log_text(encoded, URI_USER) == want
        assert reference_scrub_log_text(encoded, URI_USER) == want

    def test_an_email_shaped_username_before_a_port_is_read_as_a_token(self) -> None:
        # Disclosed ambiguity: the username is lexically a passwordless token,
        # so the password-only lane spares it and the wider lanes mask it.
        text = "https://user@contoso.com:8080&email=ada@example.test"
        assert scrub_log_text(text, URI_USER) is text
        assert reference_scrub_log_text(text, URI_USER) == text
        masked = "https://***@contoso.com:8080&email=ada@example.test"
        for rules in (URI_USER_FULL, URI_USER_PASSWORDLESS, LOG_RULES_ALL):
            assert scrub_log_text(text, rules) == masked, text
            assert reference_scrub_log_text(text, rules) == masked, text
        encoded = "https://user@contoso.com:8080%26email=ada@example.test"
        assert scrub_log_text(encoded, URI_USER_FULL) == "https://***@example.test"
        assert (
            reference_scrub_log_text(encoded, URI_USER_FULL)
            == "https://***@example.test"
        )

    def test_escaped_detail_precedes_the_ported_origin_boundary(self) -> None:
        text = r"https://token@host:8080&email=ada@example.test\nDETAIL:x"
        for rules, expected in (
            (URI_USER, r"https://token@host:***\nDETAIL:x"),
            (URI_USER_FULL, r"https://***\nDETAIL:x"),
        ):
            assert scrub_log_text(text, rules) == expected
            assert reference_scrub_log_text(text, rules) == expected

    def test_a_compact_ported_repr_still_fails_toward_masking_whole(self) -> None:
        # Retained disclosure: the compact single-quoted repr's `'` is a log
        # delimiter only before the first `:`, and the post-port delimiter set
        # is strictly `&`, `;`, and `,`, so the boundary does not arm and the
        # tail masks whole rather than leaving a partial password.
        text = "{'url':'https://example.test:8080','email':'ada@example.test'}"
        expected = "{'url':'https://example.test:***@example.test'}"
        assert scrub_log_text(text, URI_USER) == expected
        assert reference_scrub_log_text(text, URI_USER) == expected
        assert scrub_log_text(text, URI_USER_FULL) == "{'url':'https://***@example.test'}"
        assert (
            reference_scrub_log_text(text, URI_USER_FULL)
            == "{'url':'https://***@example.test'}"
        )

    def test_an_unencoded_framing_character_in_a_password_needs_encoding(
        self,
    ) -> None:
        # The Tier 1 framing characters are RFC 3986-illegal inside userinfo, so
        # the boundary that keeps an IPv6 host from reading as userinfo has two
        # visible outcomes: before any `@` (including a JSON-escaped quote) the
        # password stays unmasked; after an earlier `@` only the prefix before
        # that `@` masks. Percent-encoding the character restores full masking.
        for text in (
            "postgres://user:p[a]ss@host",
            "postgres://user:p{a}ss@host",
            'postgres://user:p"q@host',
            "postgres://user:p<q>ss@host",
            r'{"dsn":"postgres://svc:Xk9\"m2@db.internal/prod"}',
        ):
            assert scrub_log_text(text, URI_USER) is text, text
            assert scrub_log_text(text, URI_USER_FULL) is text, text
            assert reference_scrub_log_text(text, URI_USER) == text, text
            assert reference_scrub_log_text(text, URI_USER_FULL) == text, text
        partial = "postgres://svc:Xk9@m2[Qz@db.internal/prod"
        assert (
            scrub_log_text(partial, URI_USER)
            == "postgres://svc:***@m2[Qz@db.internal/prod"
        )
        assert (
            reference_scrub_log_text(partial, URI_USER)
            == "postgres://svc:***@m2[Qz@db.internal/prod"
        )
        assert (
            scrub_log_text(partial, URI_USER_FULL)
            == "postgres://***@m2[Qz@db.internal/prod"
        )
        assert (
            reference_scrub_log_text(partial, URI_USER_FULL)
            == "postgres://***@m2[Qz@db.internal/prod"
        )
        assert (
            scrub_log_text("postgres://user:p%5Ba%5Dss@host", URI_USER)
            == "postgres://user:***@host"
        )

    def test_a_password_that_is_one_correlation_token_is_preserved(self) -> None:
        text = f"https://u:{AWS_TOKEN}@h"
        assert scrub_log_text(text, URI_USER) is text
        # A composite userinfo is never exempt: the username is material too.
        composite = f"https://u:real{AWS_TOKEN}@h"
        assert scrub_log_text(composite, URI_USER) == "https://u:***@h"


class TestUriUserinfoFull:
    """The opt-in widest mode: the whole userinfo segment masks, so a
    passwordless ``scheme://token@host`` authority masks too, while,
    without an escaped ``DETAIL:`` marker, a ``host:port`` authority (no
    ``@``), empty and colon-only userinfo, and ``@`` outside the authority
    stay untouched."""

    def test_every_userinfo_shape_masks_whole(self) -> None:
        for text, expected in (
            ("https://token@host", "https://***@host"),
            ("postgres://user:pass@host", "postgres://***@host"),
            ("https://user:@host", "https://***@host"),
            ("https://:pass@host", "https://***@host"),
            # The last `@` in the authority ends the userinfo (RFC 3986
            # §3.2.1), so an unencoded `@` inside a password masks whole.
            ("https://user@contoso.com:p@ss@host", "https://***@host"),
            ("postgresql://worker:hunter2@db/prod", "postgresql://***@db/prod"),
            ("http://u:p@192.168.1.1:8080/x", "http://***@192.168.1.1:8080/x"),
        ):
            assert scrub_log_text(text, URI_USER_FULL) == expected, text
            assert scrub_log_text(expected, URI_USER_FULL) == expected, text

    def test_authorities_without_userinfo_bytes_stay_untouched(self) -> None:
        # Empty and colon-only userinfo carry no credential bytes; no `@` in
        # the authority means a host (`host:port` included), never userinfo;
        # and an `@` in a path, query, or fragment is not authority text.
        for text in (
            "https://@host",
            "https://:@host",
            "https://example.com",
            "https://example.com:8080/api",
            "url=https://example.test:8080&email=ada@example.test",
            "url=https://example.test:8080;email=ada@example.test",
            "url=https://example.test:8080,email=ada@example.test",
            "https://example.test:8080&key=1@h",
            "mailto:a@b",
            "https://host/path/alice@example.com",
            "https://host?email=alice@example.com",
            "https://host#section@2",
            "a://u:pw host",
            "plain text",
        ):
            assert scrub_log_text(text, URI_USER_FULL) is text, text

    def test_authority_inline_escaped_detail_fails_closed(self) -> None:
        # The marker is never an independent match anchor: it truncates the
        # mask only after a real candidate, and the mask then runs THROUGH it
        # (fail-closed: text after an `@` may be a password tail).
        for text, expected in (
            (
                "postgres://user:secret\\nDETAIL:connection refused",
                "postgres://***\\nDETAIL:connection refused",
            ),
            ("https://u:p@ss\\nDETAIL:x@h", "https://***\\nDETAIL:x@h"),
            ("https://token@h\\nDETAIL:x@h", "https://***\\nDETAIL:x@h"),
            ("https://:pass\\r\\nDETAIL:x", "https://***\\r\\nDETAIL:x"),
            (
                "https://u:p\\n    +   | DETAIL:x",
                "https://***\\n    +   | DETAIL:x",
            ),
        ):
            assert scrub_log_text(text, URI_USER_FULL) == expected, text
            assert scrub_log_text(expected, URI_USER_FULL) == expected, text
        # No candidate before the marker: a host, an empty userinfo, and an
        # empty username plus password are not credentials, so the marker
        # cannot create a mask out of them.
        for text in (
            "https://example.com\\nDETAIL:x",
            "https://@host\\nDETAIL:x",
            "https://:\\nDETAIL:x",
            "https://::\\nDETAIL:x",
            "https://:@host\\nDETAIL:x",
            "https://example.com:8080/api\\nDETAIL:x",
        ):
            assert scrub_log_text(text, URI_USER_FULL) is text, text

    def test_selecting_both_userinfo_rules_runs_the_widest_mode_once(self) -> None:
        text = "https://token@h postgres://u:pw@db/x"
        widest = "https://***@h postgres://***@db/x"
        assert scrub_log_text(text, URI_USER_FULL) == widest
        assert scrub_log_text(text, URI_USER + URI_USER_FULL) == widest
        assert scrub_log_text(text, URI_USER_FULL + URI_USER) == widest
        assert scrub_log_text(text, ["uri_userinfo_full", "uri_userinfo"]) == widest
        # ...and the password-only rule alone keeps its own narrower output.
        assert scrub_log_text(text, URI_USER) == "https://token@h postgres://u:***@db/x"

    def test_the_rule_is_opt_in(self) -> None:
        text = "https://token@host"
        assert scrub_log_text(text) is text
        assert scrub_log_text(text, URI_USER) is text
        assert scrub_log_text(text, LOG_RULES_ALL) == "https://***@host"
        assert scrub_log_text(text, ["uri_userinfo_full"]) == "https://***@host"
        assert "uri_userinfo_full" not in LOG_RULES_DEFAULT
        assert "uri_userinfo_full" in LOG_RULES_ALL

    def test_the_detail_rule_still_drops_the_marker_the_full_mask_kept(self) -> None:
        assert (
            scrub_log_text("postgres://user:secret\\nDETAIL:x@h')", ["uri_userinfo_full"])
            == "postgres://***\\nDETAIL:x@h')"
        )
        assert (
            scrub_log_text(
                "postgres://user:secret\\nDETAIL:x@h')",
                ["uri_userinfo_full", "pg_detail_lines"],
            )
            == "postgres://***')"
        )

    def test_the_scheme_grammar_is_required_and_adversarial_shapes_mask(self) -> None:
        for text in ("1st://u:pw@h", "0https://u:pw@h", "_https://u:pw@h"):
            assert scrub_log_text(text, URI_USER_FULL) is text, text
        assert scrub_log_text("\u093ehttps://u:pw@h", URI_USER_FULL) == (
            "\u093ehttps://***@h"
        )
        # An `@` flood inside one authority and many failing anchors sharing one
        # tail (linear because each authority scan tiles at the next `/`) settle
        # to the right value in one call; the wall-clock linearity contract is
        # the parity suite's timing lane, not a unit assertion.
        flood = "postgresql://" + "@" * 4_000 + "host/db"
        assert scrub_log_text(flood, URI_USER_FULL) == "postgresql://***@host/db"
        fail_chain = "a://u:" * 2_000 + "p" * 20_000
        assert scrub_log_text(fail_chain, URI_USER_FULL) is fail_chain

    @pytest.mark.parametrize(
        "text",
        [
            # A bare origin followed by a log field keeps the field's `@`.
            "url=https://example.test&email=ada@example.test",
            "url=https://example.test;email=ada@example.test",
            "url=https://example.test,email=ada@example.test",
            "https://example.test&email=ada@example.test",
            "url=https://example.test&ts=10:00:00&email=ada@example.test",
            "url=https://example.test;ts=10:00:00;email=ada@example.test",
            '{"url":"https://example.test","email":"ada@example.test"}',
            '{"url":"https://example.test:8080","email":"ada@example.test"}',
            "{'url':'https://example.test','email':'ada@example.test'}",
            "https://[::1]:8080\\nDETAIL:x",
            "https://token&x@host",
        ],
    )
    def test_a_log_delimiter_before_the_first_colon_stops_the_authority(
        self, text: str
    ) -> None:
        assert scrub_log_text(text, URI_USER_FULL) is text
        assert reference_scrub_log_text(text, URI_USER_FULL) == text

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("postgres://user:p&ss;w=d@host", "postgres://***@host"),
            ("postgres://user:p@ss&word@host", "postgres://***@host"),
            (
                "https://token@host&email=ada@example.test",
                "https://***@host&email=ada@example.test",
            ),
            (
                "https://token@host;email=ada@example.test",
                "https://***@host;email=ada@example.test",
            ),
            (
                "https://token@host:8080&email=ada@example.test",
                "https://***@host:8080&email=ada@example.test",
            ),
            (
                "https://token@host:8080;email=ada@example.test",
                "https://***@host:8080;email=ada@example.test",
            ),
            (
                "https://token@host:8080,email=ada@example.test",
                "https://***@host:8080,email=ada@example.test",
            ),
            (
                "https://user@contoso.com:8080&email=ada@example.test",
                "https://***@contoso.com:8080&email=ada@example.test",
            ),
            ("http://u:p@[::1]:8080/x", "http://***@[::1]:8080/x"),
        ],
    )
    def test_the_whole_userinfo_masks_before_a_log_field(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, URI_USER_FULL) == expected
        assert reference_scrub_log_text(text, URI_USER_FULL) == expected
        assert scrub_log_text(expected, URI_USER_FULL) == expected

    def test_a_whole_userinfo_that_is_one_correlation_token_is_preserved(self) -> None:
        text = f"https://{AWS_TOKEN}@h"
        assert scrub_log_text(text, URI_USER_FULL) is text
        # The composite `user:<token>` form is never exempt: the username is
        # material too, so the widest mode still masks it whole.
        for composite, expected in [
            (f"https://u:{AWS_TOKEN}@h", "https://***@h"),
            (f"https://u:{AWS_TOKEN}@h/x", "https://***@h/x"),
        ]:
            assert scrub_log_text(composite, URI_USER_FULL) == expected, composite


class TestUriUserinfoPasswordless:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("https://token@host", "https://***@host"),
            (
                "postgres://worker@db.internal:5432/prod",
                "postgres://***@db.internal:5432/prod",
            ),
            # A bare authority token is a credential wherever it sits in the
            # URL: the authority, then the path and query, stay verbatim.
            ("https://token@h/path?x=1#f", "https://***@h/path?x=1#f"),
            ("https://token@", "https://***@"),
        ],
    )
    def test_a_passwordless_authority_token_masks(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, URI_USER_PASSWORDLESS) == expected
        assert reference_scrub_log_text(text, URI_USER_PASSWORDLESS) == expected

    @pytest.mark.parametrize(
        "text",
        [
            # A colon before the userinfo-ending `@` belongs to the password rule.
            "https://user:pass@host",
            "https://u:p@ss@host",
            "https://user@contoso.com:pass@host",
            "https://:@host",
            # No userinfo byte at all, and a host:port authority is not
            # passwordless userinfo.
            "https://@host",
            "https://example.com:8080/api",
            # No `://` authority.
            "mailto:a@b",
        ],
    )
    def test_passworded_and_empty_authorities_are_spared(self, text: str) -> None:
        assert scrub_log_text(text, URI_USER_PASSWORDLESS) is text
        assert reference_scrub_log_text(text, URI_USER_PASSWORDLESS) == text

    def test_the_rule_is_opt_in(self) -> None:
        text = "https://token@host"
        assert scrub_log_text(text) is text
        assert scrub_log_text(text, URI_USER) is text
        assert scrub_log_text(text, URI_USER_FULL) == "https://***@host"
        assert scrub_log_text(text, URI_USER_PASSWORDLESS) == "https://***@host"
        assert scrub_log_text(text, LOG_RULES_ALL) == "https://***@host"
        assert "uri_userinfo_passwordless" not in LOG_RULES_DEFAULT
        assert "uri_userinfo_passwordless" in LOG_RULES_ALL

    def test_an_escaped_detail_marker_truncates_a_passwordless_authority(self) -> None:
        text = "https://token@h\\nDETAIL:x@h"
        expected = "https://***\\nDETAIL:x@h"
        assert scrub_log_text(text, URI_USER_PASSWORDLESS) == expected
        assert reference_scrub_log_text(text, URI_USER_PASSWORDLESS) == expected
        assert scrub_log_text(text, URI_USER_PASSWORDLESS + PG) == "https://***"
        # Without an authority `@` before the marker, a password-shaped
        # authority is not an independent passwordless match.
        passworded = "https://user:pass\\nDETAIL:x@h"
        assert scrub_log_text(passworded, URI_USER_PASSWORDLESS) is passworded

    def test_the_fused_pass_masks_a_password_and_a_token_in_one_call(self) -> None:
        text = "https://token@h postgres://u:pw@h and token@host"
        fused = URI_USER + URI_USER_PASSWORDLESS
        assert scrub_log_text(text, fused) == (
            "https://***@h postgres://u:***@h and token@host"
        )
        assert reference_scrub_log_text(text, fused) == (
            "https://***@h postgres://u:***@h and token@host"
        )
        # Widest mode wins, so the full lane subsumes both siblings.
        assert scrub_log_text(text, [*fused, "uri_userinfo_full"]) == (
            "https://***@h postgres://***@h and token@host"
        )

    def test_a_log_field_after_the_token_is_not_swallowed(self) -> None:
        text = "https://token@host&email=ada@example.test"
        expected = "https://***@host&email=ada@example.test"
        assert scrub_log_text(text, URI_USER_PASSWORDLESS) == expected
        assert reference_scrub_log_text(text, URI_USER_PASSWORDLESS) == expected
        bare = "https://example.test&email=ada@example.test"
        assert scrub_log_text(bare, URI_USER_PASSWORDLESS) is bare

    @pytest.mark.parametrize("field", ["&", ";", ","])
    def test_a_ported_authority_masks_its_token_and_spares_the_log_field(
        self, field: str
    ) -> None:
        # The port used to make the field's later `@` the last `@` in the
        # authority, so this lane skipped and the token leaked.
        text = f"https://token@host:8080{field}email=ada@example.test"
        expected = f"https://***@host:8080{field}email=ada@example.test"
        fused = URI_USER + URI_USER_PASSWORDLESS
        for rules in (URI_USER_PASSWORDLESS, fused):
            assert scrub_log_text(text, rules) == expected
            assert reference_scrub_log_text(text, rules) == expected
            assert scrub_log_text(expected, rules) == expected

    def test_a_token_that_is_one_correlation_token_is_preserved(self) -> None:
        text = f"https://{AWS_TOKEN}@h"
        assert scrub_log_text(text, URI_USER_PASSWORDLESS) is text


class TestUriQueryCreds:
    def test_all_four_names_are_masked_name_preserved(self) -> None:
        assert scrub_log_text("?password=x&passphrase=y&passwd=z&pwd=w") == (
            "?password=***&passphrase=***&passwd=***&pwd=***"
        )

    def test_names_are_case_insensitive(self) -> None:
        # libpq parameter names are case-insensitive and operators' DSNs
        # echo back whatever casing was written.
        assert scrub_log_text("?Password=x&PASSWORD=y&passwords=z&passw=w") == (
            "?Password=***&PASSWORD=***&passwords=z&passw=w"
        )

    def test_sslpassword_is_a_credential_name(self) -> None:
        # Client-TLS key passphrases are part of the credential name set.
        assert scrub_log_text("postgresql://h/db?sslpassword=p") == (
            "postgresql://h/db?sslpassword=***"
        )

    def test_value_runs_to_whitespace_or_ampersand_at_rides_along(self) -> None:
        # The value class does not stop at `@` — a password may legally
        # carry one, so it runs to whitespace or `&`.
        assert scrub_log_text("?password=a b?pwd=c@d&passwd=e") == (
            "?password=*** b?pwd=***&passwd=***"
        )
        assert scrub_log_text("?password=a@b") == "?password=***"
        assert scrub_log_text("?password=a@b@c&x=1") == "?password=***&x=1"

    def test_value_may_contain_equals_and_question_marks(self) -> None:
        assert scrub_log_text("?password=a=b?c") == "?password=***"

    def test_empty_value_is_not_a_mask(self) -> None:
        for text in ("?password=&x=1", "?pwd="):
            assert scrub_log_text(text) is text, text

    def test_no_scheme_is_demanded_bare_host_query(self) -> None:
        assert scrub_log_text("host/db?password=x") == "host/db?password=***"

    def test_value_stops_at_python_whitespace_not_rust_whitespace(self) -> None:
        # U+001C is `\s` for the chain (the file-separator divergence
        # pinned above); U+00A0 is whitespace under both.
        assert scrub_log_text("?password=a\x1cb") == "?password=***\x1cb"
        assert scrub_log_text("?password=a\u00a0b") == "?password=***\u00a0b"

    def test_a_delimiter_inside_a_value_is_swallowed_with_it(self) -> None:
        # Greedy value: the second `?pwd=` is inside the first value, so it
        # is masked as part of it, never rescanned (the no-cascade rule).
        assert scrub_log_text("a?password=1?pwd=2") == "a?password=***"


class TestLibpqConninfoCreds:
    """The libpq keyword/value conninfo
    anchor grammar of the shared conninfo pass."""

    def test_the_keyword_form_needs_neither_scheme_nor_query_delimiter(self) -> None:
        assert scrub_log_text("host=h password=p") == "host=h password=***"
        assert scrub_log_text("password=p") == "password=***"

    def test_a_longer_word_tail_is_not_an_anchor(self) -> None:
        # The lookbehind: `cpwd=` is not `pwd=`, `apassword=` not
        # `password=`, `_password=` not `password=`.
        for text in ("cpwd=x pwd=y", "apassword=x", "_password=x", "1password=x"):
            if text == "cpwd=x pwd=y":
                assert scrub_log_text(text) == "cpwd=x pwd=***"
            else:
                assert scrub_log_text(text) is text, text

    def test_the_lookbehind_class_is_ascii_so_a_unicode_letter_anchors(self) -> None:
        # The live chain spells the class `[A-Za-z0-9_]` explicitly — a
        # Unicode letter is not in it, so `épassword=x` masks (where the
        # userinfo rule's Unicode `\w` boundary check would disagree).
        assert scrub_log_text("épassword=x") == "épassword=***"

    def test_single_quoted_values_carry_spaces_and_escapes(self) -> None:
        assert scrub_log_text("host=db PASSWORD='hun ter2'") == "host=db PASSWORD=***"
        assert scrub_log_text("host='db host' password='p w' user=u") == (
            "host='db host' password=*** user=u"
        )
        assert scrub_log_text("?password='a\\'b'&x=1") == "?password=***&x=1"
        assert scrub_log_text("?password='a\\\\'&x=1") == "?password=***&x=1"
        assert scrub_log_text("password='a\\'\\'' x") == "password=*** x"

    def test_an_unterminated_quote_falls_back_to_the_token_leg(self) -> None:
        # The quoted leg fails (no closing quote); the unquoted token —
        # which keeps the leading quote — takes the same start.
        assert scrub_log_text("?password='unterminated") == "?password=***"
        assert scrub_log_text("?password='unterminated &password=x") == (
            "?password=*** &password=***"
        )

    def test_a_real_newline_inside_the_quotes_rides_along(self) -> None:
        # The chain's quoted class `[^'\\]` accepts a real newline; only a
        # backslash's follower may not be one.
        assert scrub_log_text("?password='multi\nline real-nl'&x=1") == "?password=***&x=1"

    def test_a_question_mark_before_a_name_is_also_a_keyword_anchor(self) -> None:
        # `?` is a non-`[A-Za-z0-9_]` char: the libpq-only grammar masks
        # it too, which is why the two names must share ONE pass — the
        # combined leftmost scan, never two sequential substitutions.
        assert scrub_log_text("host=h password=p ?password=q", LIBPQ) == (
            "host=h password=*** ?password=***"
        )
        assert scrub_log_text("host=h password=p ?password=q", URI_QUERY) == (
            "host=h password=p ?password=***"
        )

    def test_aws_secret_access_key_masks_in_env_ini_logfmt_and_query_forms(self) -> None:
        secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        for text, rules, expected in [
            (
                f"AWS_SECRET_ACCESS_KEY={secret}",
                LIBPQ,
                "AWS_SECRET_ACCESS_KEY=***",
            ),
            (
                f"export AWS_SECRET_ACCESS_KEY={secret}+a=",
                None,
                "export AWS_SECRET_ACCESS_KEY=***",
            ),
            (
                f'aws_secret_access_key = "{secret}"',
                LIBPQ,
                "aws_secret_access_key = ***",
            ),
            (
                f"aws_secret_access_key='{secret}'",
                LIBPQ,
                "aws_secret_access_key=***",
            ),
            (
                f"?aws_secret_access_key={secret}&ok=1",
                URI_QUERY,
                "?aws_secret_access_key=***&ok=1",
            ),
            (
                f"env AWS_SECRET_ACCESS_KEY={secret}+x/y= region=us-east-1",
                None,
                "env AWS_SECRET_ACCESS_KEY=*** region=us-east-1",
            ),
        ]:
            assert scrub_log_text(text, rules) == expected, text
            assert reference_scrub_log_text(text, rules) == expected, text
        for untouched in (
            f"xaws_secret_access_key={secret}",
            f"_aws_secret_access_key={secret}",
            '{"aws_secret_access_key": "secret123"}',
            "aws_secret_access_key: secret123",
        ):
            for rules in (URI_QUERY, LIBPQ, None):
                assert scrub_log_text(untouched, rules) is untouched, (rules, untouched)
                assert reference_scrub_log_text(untouched, rules) == untouched, (rules, untouched)

    def test_the_two_names_run_one_combined_pass(self) -> None:
        text = "host=h password=p ?password=q"
        both = scrub_log_text(text, ["uri_query_creds", "libpq_conninfo_creds"])
        assert both == scrub_log_text(text) == "host=h password=*** ?password=***"


class TestUriQueryCredsExtended:
    """The fifth named rule: the SAME ``[?&]`` URI-query anchor over the
    EXTENDED credential-key set — the shared six plus the ops-standard
    query-parameter names the adoption verdict flagged (``sig=``,
    ``api_key=``, ``sas_token=``). The set's sources are the published
    scanner lists, transcribed and closed (ESLint
    ``no-credentials-in-query-params`` (eslint-plugin-browser-security)'s
    default sensitive terms, detect-secrets' AWS secret-keyword list,
    Azure's own SAS query
    grammar ``?sv=...&sig=...``; the problem class is CWE-598 — query
    strings land in access logs, proxy logs, browser history, and the
    ``Referer`` header). A NEW NAME, not an ``extra_keys=`` parameter:
    the design charter closes the choice (new scrubs arrive as new named
    rules with their own pinned contracts, never as parameters — a
    pinned contract a caller can widen is not pinned).

    Byte-identity discipline: the shared six's vectors are unchanged
    under every lane, including the default chain (the superset lane
    only ADDS names)."""

    EXTENDED_NAMES = EXTENDED_RULE_NAMES

    def test_every_extended_name_is_masked_name_preserved(self) -> None:
        for name in self.EXTENDED_NAMES:
            assert scrub_log_text(f"?{name}=v&x=1", ["uri_query_creds_extended"]) == (
                f"?{name}=***&x=1"
            ), name

    def test_the_shared_six_ride_along_superset_lane(self) -> None:
        for name in (
            "aws_secret_access_key",
            "password",
            "passphrase",
            "passwd",
            "pwd",
            "sslpassword",
        ):
            assert scrub_log_text(f"?{name}=v", ["uri_query_creds_extended"]) == (
                f"?{name}=***"
            ), name

    def test_names_are_case_insensitive(self) -> None:
        for name in (
            *self.EXTENDED_NAMES,
            "aws_secret_access_key",
            "password",
            "passphrase",
            "passwd",
            "pwd",
            "sslpassword",
        ):
            upper = name.upper()
            assert scrub_log_text(f"?{upper}=v", ["uri_query_creds_extended"]) == (
                f"?{upper}=***"
            ), name
        # Mixed-case spellings also survive the full default chain.
        assert scrub_log_text("?Auth_Token=a&Aws_Secret_Access_Key=b&Client_Secret=c") == (
            "?Auth_Token=***&Aws_Secret_Access_Key=***&Client_Secret=***"
        )

    def test_the_default_chain_includes_the_extension(self) -> None:
        # The full chain runs the widest key set: the adoption verdict's
        # whole point (a scrubber that leaves ?sig= verbatim without an
        # opt-in is the under-redaction direction). The shared six's
        # default-chain vectors do not move (the parity corpus pins them
        # lane by lane).
        assert scrub_log_text("?sig=abc&api_key=x") == "?sig=***&api_key=***"
        assert scrub_log_text("?password=x&token=y") == "?password=***&token=***"

    def test_the_default_chain_masks_access_token_end_to_end(self) -> None:
        # CWE-598's canonical leak shape, through the FULL chain (no
        # rule named): the query value lands in access logs, proxy
        # logs, browser history, and the Referer header, so the
        # default scrubber owes it the mask.
        assert scrub_log_text(
            "GET https://idp.example.com/sso?client_id=abc&access_token=supersecret123 HTTP/1.1"
        ) == "GET https://idp.example.com/sso?client_id=abc&access_token=*** HTTP/1.1"
        assert scrub_log_text("?refresh_token=rt99&oauth_token=ot77") == (
            "?refresh_token=***&oauth_token=***"
        )

    def test_the_base_rule_still_answers_only_the_shared_six(self) -> None:
        # uri_query_creds's own contract does not widen: sig/api_key/
        # sas_token/key are invisible to it (an explicit-rules caller
        # keeps the exact six-name behavior).
        for name in self.EXTENDED_NAMES:
            assert scrub_log_text(f"?{name}=v", ["uri_query_creds"]) == f"?{name}=v", name

    def test_delimiter_boundaries(self) -> None:
        # The anchor is the char IMMEDIATELY before the name: `?`/`&`
        # fire, a word char never does (the longest-first resolution
        # puts the check on the right char: `xapi_key=`'s "api_key"
        # suffix match anchors on `x`, a word char — no mask).
        assert scrub_log_text("page?key=v", ["uri_query_creds_extended"]) == "page?key=***"
        assert scrub_log_text("&&key=v", ["uri_query_creds_extended"]) == "&&key=***"
        assert scrub_log_text("??key=v", ["uri_query_creds_extended"]) == "??key=***"
        assert scrub_log_text("?xkey=v", ["uri_query_creds_extended"]) == "?xkey=v"
        assert scrub_log_text("xkey=v", ["uri_query_creds_extended"]) == "xkey=v"
        # POSTURE CHANGE (the closed-set widening): `oauth_token=` masked
        # the seam this pin once documented (the evidenced `_token` family
        # — `access_token=` the canonical CWE-598 shape — joined the set,
        # `auth_token=` with it).
        assert scrub_log_text("?oauth_token=v", ["uri_query_creds_extended"]) == "?oauth_token=***"
        assert scrub_log_text("?auth_token=v", ["uri_query_creds_extended"]) == "?auth_token=***"
        non_anchored = "auth_token=v"
        assert scrub_log_text(non_anchored, ["uri_query_creds_extended"]) is non_anchored
        # The `#`-fragment and host splits are the caller's URL parsing:
        # the grammar sees only the query-string text it is given.
        assert scrub_log_text("https://h/p?sig=abc", ["uri_query_creds_extended"]) == (
            "https://h/p?sig=***"
        )

    def test_longest_first_suffix_resolution(self) -> None:
        # `key` is a trailing substring of `api_key`/`access_key`, and
        # `token` of `sas_token`: the LONGEST name wins, whose anchor
        # sits before the whole name. The shorter suffix's own anchor
        # position would be a name char — blocked either way.
        assert scrub_log_text("?api_key=v", ["uri_query_creds_extended"]) == "?api_key=***"
        assert scrub_log_text("?access_key=v", ["uri_query_creds_extended"]) == (
            "?access_key=***"
        )
        assert scrub_log_text("?sas_token=v", ["uri_query_creds_extended"]) == (
            "?sas_token=***"
        )
        # The prefix pairs include `pw` inside `pwd`. Each name matches
        # only its own full text at the `=`, so `?pw=` and `?pwd=` both
        # mask (as themselves), while a word-char tail (`pwx=`) or head
        # (`xpw=`) is a near miss, never a mask.
        assert scrub_log_text("?pw=v", ["uri_query_creds_extended"]) == "?pw=***"
        assert scrub_log_text("?pwd=v", ["uri_query_creds_extended"]) == "?pwd=***"
        assert scrub_log_text("?pwx=v", ["uri_query_creds_extended"]) == "?pwx=v"
        assert scrub_log_text("xpw=v", ["uri_query_creds_extended"]) == "xpw=v"

    def test_value_spanning_to_end_of_string(self) -> None:
        # The token leg runs to whitespace/`&` — end of text included —
        # and a value may carry `=`/`@`.
        assert scrub_log_text("?sig=to_end_of_string", ["uri_query_creds_extended"]) == (
            "?sig=***"
        )
        assert scrub_log_text("?key=a=b@c", ["uri_query_creds_extended"]) == "?key=***"
        assert scrub_log_text("?key=a b?key=c", ["uri_query_creds_extended"]) == (
            "?key=*** b?key=***"
        )

    def test_quoted_values_and_the_empty_value_boundary(self) -> None:
        # The libpq value legs are the shared grammar's.
        assert scrub_log_text("?key='a b'&x=1", ["uri_query_creds_extended"]) == (
            "?key=***&x=1"
        )
        assert scrub_log_text("?key='unterminated &sig=x", ["uri_query_creds_extended"]) == (
            "?key=*** &sig=***"
        )
        assert scrub_log_text("?sig=", ["uri_query_creds_extended"]) == "?sig="
        assert scrub_log_text("?sig", ["uri_query_creds_extended"]) == "?sig"

    def test_the_lookbehind_anchor_stays_the_shared_six(self) -> None:
        # The extension is URI-query-shaped: the libpq keyword grammar
        # keeps the shared six (`key=k` at text start is a libpq
        # keyword shape no source names).
        assert scrub_log_text("key=k password=p", ["libpq_conninfo_creds"]) == "key=k password=***"
        assert scrub_log_text(
            "key=k password=p", ["libpq_conninfo_creds", "uri_query_creds_extended"]
        ) == "key=k password=***"

    def test_the_three_names_still_run_one_combined_pass(self) -> None:
        text = "host=h password=p ?sig=q&token=r"
        all_three = scrub_log_text(
            text, ["uri_query_creds", "uri_query_creds_extended", "libpq_conninfo_creds"]
        )
        assert all_three == scrub_log_text(text) == "host=h password=*** ?sig=***&token=***"

    def test_an_extended_key_value_never_survives_the_default_chain(self) -> None:
        # Redaction completeness, per name: an alnum payload planted
        # behind each extended key shape never survives the full chain.
        for name in (*EXTENDED_RULE_NAMES, "password"):
            assert scrub_log_text(f"?{name}=s3cretVal99&x=1") == f"?{name}=***&x=1"


class TestUriQueryCredsBare:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("key=x", "key=***"),
            ("token=x&auth=y", "token=***&auth=***"),
            ("AUTH=x", "AUTH=***"),
            ("api_key=x", "api_key=***"),
            ("password=x", "password=***"),
            ("?key=x", "?key=***"),
            ("a=1&key=x", "a=1&key=***"),
            # The extended value grammar is the same one: `[ \t]*` around the
            # `=`, quoted and unquoted values, and `;` is value content.
            ("key = 'a b'", "key = ***"),
            ("key=x;token=y", "key=***"),
        ],
    )
    def test_the_extended_key_set_masks_at_a_bare_anchor(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, URI_QUERY_BARE) == expected
        assert reference_scrub_log_text(text, URI_QUERY_BARE) == expected

    @pytest.mark.parametrize(
        "text",
        [
            # Byte 0, `?`, and `&` are the only anchors.
            " key=x",
            "\nkey=x",
            "x=1 key=x",
            # No percent-decoding, and an empty value is not a mask.
            "%6bey=x",
            "key=",
        ],
    )
    def test_a_non_anchored_or_empty_parameter_stays(self, text: str) -> None:
        assert scrub_log_text(text, URI_QUERY_BARE) is text
        assert reference_scrub_log_text(text, URI_QUERY_BARE) == text

    def test_the_rule_is_opt_in_and_the_narrow_lanes_stay_pinned(self) -> None:
        assert scrub_log_text("key=x") == "key=x"
        assert scrub_log_text("key=x", URI_QUERY) == "key=x"
        assert scrub_log_text("key=x", ["uri_query_creds_extended"]) == "key=x"
        assert scrub_log_text("key=x", URI_QUERY_BARE) == "key=***"
        assert scrub_log_text("key=x", LOG_RULES_ALL) == "key=***"
        assert "uri_query_creds_bare" not in LOG_RULES_DEFAULT
        assert "uri_query_creds_bare" in LOG_RULES_ALL
        # The widest selected query mode wins the whole pass, so naming the
        # bare lane never re-exposes a name a narrower lane scrubs.
        both = ["uri_query_creds", "uri_query_creds_bare"]
        assert scrub_log_text("key=x", both) == "key=***"
        assert reference_scrub_log_text("key=x", both) == "key=***"
        with_lookbehind = URI_QUERY_BARE + LIBPQ
        assert scrub_log_text("key=x password=y", with_lookbehind) == (
            "key=*** password=***"
        )
        assert reference_scrub_log_text("key=x password=y", with_lookbehind) == (
            "key=*** password=***"
        )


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
        assert reference_scrub_log_text(text, AUTH) == expected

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
            assert reference_scrub_log_text(text, AUTH) == expected, text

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
            assert reference_scrub_log_text(text, AUTH) == expected, text

        for text in (
            r"\\nAuthorization: Bearer abc",
            "my_authorization: Bearer abc",
        ):
            assert scrub_log_text(text, AUTH) is text, text
            assert reference_scrub_log_text(text, AUTH) == text, text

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
            assert reference_scrub_log_text(text, AUTH) == expected, text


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
        assert reference_scrub_log_text(text, BARE_BEARER) == text, text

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
            assert reference_scrub_log_text(text, BARE_BEARER) == expected, text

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
            assert reference_scrub_log_text(text, AUTH) == expected, text

    def test_combined_with_auth_headers_in_one_pass(self) -> None:
        text = "Authorization: Bearer short Bearer ab1234"
        expected = "Authorization: Bearer *** Bearer ***"
        for rules in (
            ["auth_headers", "bare_bearer"],
            ["bare_bearer", "auth_headers"],
            ["auth_headers", "auth_headers", "bare_bearer"],
        ):
            assert scrub_log_text(text, rules) == expected, rules
            assert reference_scrub_log_text(text, rules) == expected, rules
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
        assert reference_scrub_log_text(text, AUTH) == auth_only, text
        assert scrub_log_text(text, BARE_BEARER) == bearer_only, text
        assert reference_scrub_log_text(text, BARE_BEARER) == bearer_only, text
        for rules in (
            ["auth_headers", "bare_bearer"],
            ["bare_bearer", "auth_headers"],
        ):
            out = scrub_log_text(text, rules)
            assert out == combined, (text, rules)
            assert reference_scrub_log_text(text, rules) == combined, (text, rules)
            assert secret not in out, (text, rules)
        out = scrub_log_text(text, LOG_RULES_ALL)
        assert out == all_rules, text
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == all_rules, text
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
        assert reference_scrub_log_text(text, BARE_BEARER) == text, text
        got_all = scrub_log_text(text, LOG_RULES_ALL)
        assert got_all == expected_all, text
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected_all, text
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
        assert reference_scrub_log_text(text, BARE_BEARER) == text, text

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
        assert reference_scrub_log_text(text, BARE_BEARER) == expected, text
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected, text

    def test_the_pass_runs_before_jwt_tokens(self) -> None:
        # A padded JWT masks whole under `bare_bearer` (its `=` is token
        # padding), while `jwt_tokens` alone stops before the `=`.
        padded = f"Bearer {JWT_TOKEN}="
        assert scrub_log_text(padded, JWT) == "Bearer ***="
        assert scrub_log_text(padded, ["bare_bearer", "jwt_tokens"]) == "Bearer ***"
        assert reference_scrub_log_text(padded, ["bare_bearer", "jwt_tokens"]) == (
            "Bearer ***"
        )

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
            assert reference_scrub_log_text(text, rules) == expected, (text, rules)
            assert scrub_log_text(expected, rules) == expected, (text, rules)
        # `LOG_RULES_ALL` layers the query and header lanes on top, so its exact
        # value is pinned below; here it only has to leave no secret behind.
        got_all = scrub_log_text(text, LOG_RULES_ALL)
        assert "abc123secret" not in got_all, (text, got_all)
        assert "YWJjMTIz" not in got_all, (text, got_all)
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == got_all, text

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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == got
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
            assert reference_scrub_log_text(text) == default_out, text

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
            assert reference_scrub_log_text(text, rules) == text, (text, rules)

    def test_an_underscore_blocks_the_colon_anchor_boundary(self) -> None:
        # `x-proxy-authorization` keeps its name under the word-byte rule, but
        # the underscore spelling is not that name, so the run is a credential.
        for text, expected in (
            ("Bearer x-proxy_authorization: secret", "Bearer ***: secret"),
            ("Bearer my_authorization: secret", "Bearer ***: secret"),
        ):
            for rules in (BARE_BEARER, BARE_BEARER_STRICT):
                assert scrub_log_text(text, rules) == expected, (text, rules)
                assert reference_scrub_log_text(text, rules) == expected, (text, rules)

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
                assert reference_scrub_log_text(text, rules) == text, (text, rules)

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
            assert reference_scrub_log_text(text, rules) == "Bearer ***: value", (
                text,
                rules,
            )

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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected_all, text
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
            assert reference_scrub_log_text(text, rules) == text, (text, rules)
        # `LOG_RULES_ALL`'s wider `auth_headers` arm masks the whole value.
        assert scrub_log_text(text, LOG_RULES_ALL) == "Bearer ***", text
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == "Bearer ***", text

    @pytest.mark.parametrize("delimiter", [":", "!", "?", "#", "&", "|", r"\n"])
    def test_a_punctuated_mask_is_a_one_round_fixed_point(self, delimiter: str) -> None:
        text = f"Bearer ***{delimiter}"
        for rules in (BARE_BEARER, BARE_BEARER_STRICT, LOG_RULES_ALL):
            assert scrub_log_text(text, rules) is text, (text, rules)
            assert reference_scrub_log_text(text, rules) == text, (text, rules)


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
        assert reference_scrub_log_text(text, AUTH_EXTENDED) == expected

    @pytest.mark.parametrize("landing", [")", ":"], ids=["closer", "colon"])
    @pytest.mark.parametrize("separator", [" ", r"\t"], ids=["raw", "literal"])
    def test_structural_landing_guards_nested_scheme_in_single_token_lane(
        self, landing: str, separator: str
    ) -> None:
        text = f"Authorization: Bearer abcdef123456{landing}{separator}Bearer SECRETMARK42"

        out = scrub_log_text(text, AUTH_EXTENDED)

        assert out == "Authorization: Bearer ***"
        assert "SECRETMARK42" not in out
        assert reference_scrub_log_text(text, AUTH_EXTENDED) == out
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
        assert reference_scrub_log_text(text, AUTH_EXTENDED) == expected
        assert reference.reference_scrub_log_text_once(text, AUTH_EXTENDED) == expected
        assert scrub_log_text(out, AUTH_EXTENDED) == out

    def test_single_token_lane_preserves_correlation_tail_in_quoted_frames(self) -> None:
        for text in (
            '{"Authorization": "Bearer~2cfeea2142b1 :: 401"}',
            "curl -H 'Authorization: Bearer~2cfeea2142b1 :: 401' https://x",
        ):
            assert scrub_log_text(text, AUTH_EXTENDED) is text
            assert reference_scrub_log_text(text, AUTH_EXTENDED) == text
            assert reference.reference_scrub_log_text_once(text, AUTH_EXTENDED) == text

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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected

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
        assert reference_scrub_log_text(text, AUTH_EXTENDED) == "Authorization: ***"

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
        assert reference_scrub_log_text(text, AUTH_EXTENDED) == expected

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
        assert reference_scrub_log_text(text, AUTH_EXTENDED) == expected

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
            assert reference_scrub_log_text(text, rules) == expected, (text, rules)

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
        for rules in (
            AUTH_EXTENDED,
            AUTH_STRICT,
            AUTH_STRICT + AUTH_EXTENDED,
            LOG_RULES_ALL,
        ):
            assert reference_scrub_log_text(text, rules) == expected, rules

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
        assert reference_scrub_log_text(text, AUTH_EXTENDED) == expected

    def test_an_inner_escaped_quote_stays_inside_an_escaped_frame(self) -> None:
        text = r'\"Authorization\": \"Bearer abc\\\"def\"'
        expected = r'\"Authorization\": \"Bearer ***\"'
        assert scrub_log_text(text, AUTH_EXTENDED) == expected
        assert reference_scrub_log_text(text, AUTH_EXTENDED) == expected

    def test_bare_auth_params_with_escaped_quotes_mask_the_whole_list(self) -> None:
        text = r'Authorization: Digest username=\"Mufasa\", realm=\"x\"'

        assert scrub_log_text(text, AUTH_EXTENDED) == "Authorization: Digest ***"
        assert reference_scrub_log_text(text, AUTH_EXTENDED) == "Authorization: Digest ***"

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
        assert reference_scrub_log_text(text, AUTH_EXTENDED) == expected
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected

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
        assert reference_scrub_log_text(text, AUTH_EXTENDED) == text

    def test_the_rule_is_opt_in_and_is_a_one_round_fixed_point(self) -> None:
        already = "Authorization: Bearer ***"
        assert scrub_log_text(already, AUTH_EXTENDED) == already
        assert reference_scrub_log_text(already, AUTH_EXTENDED) == already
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
        assert reference_scrub_log_text(quoted, LOG_RULES_ALL) == (
            '"Authorization": "Bearer ***"'
        )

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
            assert reference_scrub_log_text(text, AUTH_EXTENDED) == expected, text
        once = scrub_log_text("authorization=Digest username=x&next=1", AUTH_EXTENDED)
        assert scrub_log_text(once, AUTH_EXTENDED) == once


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
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected, text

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
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected, text
        assert scrub_log_text(expected, AUTH_STRICT) == expected, expected
        assert reference_scrub_log_text(expected, AUTH_STRICT) == expected, expected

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
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected
        assert scrub_log_text(expected, AUTH_STRICT) == expected
        assert reference_scrub_log_text(expected, AUTH_STRICT) == expected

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
            assert reference_scrub_log_text(text, rules) == expected, (rules, text)
            assert scrub_log_text(expected, rules) == expected, (rules, expected)
            assert reference_scrub_log_text(expected, rules) == expected, (rules, expected)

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
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected, text
        assert scrub_log_text(expected, AUTH_STRICT) == expected, expected
        assert reference_scrub_log_text(expected, AUTH_STRICT) == expected, expected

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
        assert reference_scrub_log_text(text, AUTH_STRICT) == text, text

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
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected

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
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected

    def test_a_leading_correlation_token_survives_masking_the_rest_of_the_value(self) -> None:
        text = "Authorization: github~abc1234def56 trailing"

        masked = scrub_log_text(text, AUTH_STRICT)

        assert masked == "Authorization: github~abc1234def56 ***"
        assert reference_scrub_log_text(text, AUTH_STRICT) == masked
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
        assert reference_scrub_log_text(text, rules) == text
        assert reference.reference_scrub_log_text_once(text, rules) == text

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
            assert reference_scrub_log_text(text, rules) == text, (text, rules)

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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
        assert scrub_log_text(out, rules) == out
        assert reference.reference_scrub_log_text_once(out, rules) == out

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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == out
        assert reference.reference_scrub_log_text_once(text, rules) == out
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
        assert reference_scrub_log_text(text, AUTH_STRICT) == out
        assert reference.reference_scrub_log_text_once(text, AUTH_STRICT) == out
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
        assert reference_scrub_log_text(text, AUTH_STRICT) == out
        assert reference.reference_scrub_log_text_once(text, AUTH_STRICT) == out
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
        assert reference_scrub_log_text(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == out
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
        assert reference_scrub_log_text(text, rules) == text
        assert reference.reference_scrub_log_text_once(text, rules) == text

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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected
        assert reference.reference_scrub_log_text_once(text, AUTH_STRICT) == expected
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
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected
        assert reference.reference_scrub_log_text_once(text, AUTH_STRICT) == expected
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
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected
        assert reference.reference_scrub_log_text_once(text, AUTH_STRICT) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
        assert scrub_log_text(out, rules) == out

    def test_nested_flattened_correlation_guard_fails_closed(self) -> None:
        text = (
            "x-api-key: k1&authorization=Bearer~2cfeea2142b1 "
            "github~0123456789ab&hunter2secret"
        )

        strict_out = scrub_log_text(text, AUTH_STRICT)
        assert strict_out == "x-api-key: k1&authorization=Bearer~2cfeea2142b1 ***"
        assert reference_scrub_log_text(text, AUTH_STRICT) == strict_out
        assert reference.reference_scrub_log_text_once(text, AUTH_STRICT) == strict_out

        all_out = scrub_log_text(text, LOG_RULES_ALL)
        assert all_out == "x-api-key: ***"
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == all_out
        assert scrub_log_text(all_out, LOG_RULES_ALL) == all_out

        payload = "?authorization=Bearer~2cfeea2142b1 github~0123456789ab&hunter2secret"
        expected_payload = "?authorization=Bearer~2cfeea2142b1 ***"
        wrapped = json.dumps({"hdr": payload, "next": "safe"})
        expected = json.dumps({"hdr": expected_payload, "next": "safe"})
        for rules in (AUTH_STRICT, LOG_RULES_ALL):
            out = scrub_log_text(wrapped, rules)
            assert out == expected
            assert json.loads(out) == json.loads(expected)
            assert reference_scrub_log_text(wrapped, rules) == expected
            assert scrub_log_text(out, rules) == out

    def test_active_cookie_anchor_keeps_correlation_tail_under_all(self) -> None:
        token = "Bearer~2cfeea2142b1"
        text = f"Authorization: {token} Cookie: sid=secret123"

        strict_out = scrub_log_text(text, AUTH_STRICT)
        assert strict_out == f"Authorization: {token} ***"
        assert reference_scrub_log_text(text, AUTH_STRICT) == strict_out

        all_out = scrub_log_text(text, LOG_RULES_ALL)
        assert all_out == f"Authorization: {token} Cookie: ***"
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == all_out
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
        assert reference_scrub_log_text(text, rules) == out
        assert reference.reference_scrub_log_text_once(text, rules) == out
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
        assert reference_scrub_log_text(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == out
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

            assert (
                out,
                reference_scrub_log_text(text, rules),
                reference.reference_scrub_log_text_once(text, rules),
            ) == (text, text, text)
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
            assert reference_scrub_log_text(text, rules) == expected
            assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, AUTH_STRICT) == "Authorization: ***"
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
            assert reference_scrub_log_text(text, AUTH_STRICT) == text, text

    def test_the_lane_widens_the_extended_lane_on_a_union(self) -> None:
        # Selected together, both grammars scan and the widest span wins, so a
        # value the extended lane spares still masks.
        both = AUTH_STRICT + AUTH_EXTENDED
        text = "Authorization: opaque_tok"
        assert scrub_log_text(text, AUTH_EXTENDED) == text
        assert scrub_log_text(text, both) == "Authorization: ***"
        assert reference_scrub_log_text(text, both) == "Authorization: ***"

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
            assert reference_scrub_log_text(text, rules) == expected, (text, rules)
        assert scrub_log_text(expected, AUTH_STRICT) == expected, expected
        assert reference_scrub_log_text(expected, AUTH_STRICT) == expected, expected
        # The boundary resolves in one grammar round, so the first round is
        # already the final value.
        assert reference.reference_scrub_log_text_once(text, AUTH_STRICT) == expected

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
            assert reference_scrub_log_text(text, AUTH_STRICT) == expected
            assert reference.reference_scrub_log_text_once(text, AUTH_STRICT) == expected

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
            assert reference_scrub_log_text(text, rules) == expected, (text, rules)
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
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected_strict, text
        assert scrub_log_text(expected_strict, AUTH_STRICT) is expected_strict, (
            expected_strict
        )
        assert scrub_log_text(text, LOG_RULES_ALL) == expected_all, text
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected_all, text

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
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected_strict, text
        assert scrub_log_text(expected_strict, AUTH_STRICT) is expected_strict, (
            expected_strict
        )
        strict_and_cookie = ["auth_headers_strict", "cookie_headers"]
        assert scrub_log_text(text, strict_and_cookie) == expected_with_cookie, text
        assert (
            reference_scrub_log_text(text, strict_and_cookie) == expected_with_cookie
        ), text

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
            assert reference_scrub_log_text(text, AUTH_STRICT) == expected, text
        api_key = "x-api-key: github~abc1234def56 trailing"
        assert scrub_log_text(api_key, API_KEY) == (
            "x-api-key: github~abc1234def56 ***"
        )
        assert reference_scrub_log_text(api_key, API_KEY) == (
            "x-api-key: github~abc1234def56 ***"
        )
        api_key_masked = "x-api-key: ***&db=1"
        assert scrub_log_text(api_key_masked, API_KEY) is api_key_masked
        assert reference_scrub_log_text(api_key_masked, API_KEY) == api_key_masked
        followed = "Authorization: Bearer github~abc1234def56 db prose"
        assert scrub_log_text(followed, AUTH_STRICT) is followed
        assert reference_scrub_log_text(followed, AUTH_STRICT) == followed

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
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected, text
        assert scrub_log_text(text, LOG_RULES_ALL) == expected, text
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected, text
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
        assert reference_scrub_log_text(text, AUTH_STRICT) == text, text

    def test_empty_closer_frame_before_cookie_preserves_cookie_for_all(self) -> None:
        text = "(Authorization: ) Cookie: sid=1"
        assert scrub_log_text(text, AUTH_STRICT) == "(Authorization: ***"
        assert reference_scrub_log_text(text, AUTH_STRICT) == "(Authorization: ***"
        expected = "(Authorization: ) Cookie: ***"
        assert scrub_log_text(text, LOG_RULES_ALL) == expected
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected

    def test_quoted_header_frames_keep_the_whole_value_fail_closed(self) -> None:
        text = '{"Authorization": "Bearer *** secret"}'
        expected = '{"Authorization": "Bearer ***"}'

        assert scrub_log_text(text, AUTH_STRICT) == expected
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected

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
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected_strict, text
        assert scrub_log_text(text, LOG_RULES_ALL) == expected_all, text
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected_all, text

    def test_non_anchor_commas_and_semicolons_still_mask_whole(self) -> None:
        for text, expected in (
            ("authorization=a,b;c", "authorization=***"),
            ("Authorization: opaque_tok;v=2", "Authorization: ***"),
        ):
            assert scrub_log_text(text, AUTH_STRICT) == expected, text
            assert reference_scrub_log_text(text, AUTH_STRICT) == expected, text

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
            if not (
                rules == LOG_RULES_DEFAULT
                and text == 'Authorization: CustomScheme "a"Cookie: sid=secret123'
            ):
                assert reference_scrub_log_text(text, rules) == expected, (rules, text)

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
            assert reference_scrub_log_text(text, rules) == expected, (rules, text)
            assert scrub_log_text(out, rules) == out, (rules, out)
            assert reference_scrub_log_text(out, rules) == out, (rules, out)

    def test_wrapper_quoted_auth_masks_nested_cookie_and_stays_fixed_point(self) -> None:
        text = "Error('Authorization: Cookie: sid=secret123')"
        for rules, expected in (
            (AUTH_STRICT, "Error('Authorization: ***')"),
            (LOG_RULES_ALL, "Error('Authorization: Cookie: ***')"),
            (LOG_RULES_DEFAULT, "Error('Authorization: Cookie: ***')"),
        ):
            out = scrub_log_text(text, rules)
            assert out == expected, (rules, text)
            assert reference_scrub_log_text(text, rules) == expected, (rules, text)
            assert scrub_log_text(out, rules) == out, (rules, out)
            assert reference_scrub_log_text(out, rules) == out, (rules, out)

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
            else:
                assert reference_scrub_log_text(text, rules) == expected, (rules, text)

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
                assert reference_scrub_log_text(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == out
        assert reference.reference_scrub_log_text_once(text, rules) == out
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    def test_uri_query_status_preserves_shell_wrapper_and_literal_tab(
        self, rules: list[str]
    ) -> None:
        text = "curl -H 'GET https://x/v1?authorization=Bearer tok123 :: 401'\\trejected"
        expected = "curl -H 'GET https://x/v1?authorization=Bearer *** :: 401'\\trejected"

        out = scrub_log_text(text, rules)

        assert out == expected
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    def test_uri_query_quoted_value_status_preserves_literal_tab_boundary(
        self, rules: list[str]
    ) -> None:
        text = '?authorization="Bearer tok123" :: 401\\trejected'
        expected = '?authorization="Bearer ***" :: 401\\trejected'

        out = scrub_log_text(text, rules)

        assert out == expected
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
        assert scrub_log_text(out, rules) == out

    def test_literal_escaped_whitespace_masks_scheme_and_nested_credentials(
        self,
    ) -> None:
        scheme_text = r"?authorization=Bearer\tSECRETMARK42"
        scheme_expected = r"?authorization=Bearer\t***"
        for rules in (AUTH_STRICT, LOG_RULES_ALL):
            out = scrub_log_text(scheme_text, rules)
            assert out == scheme_expected, (rules, out)
            assert reference_scrub_log_text(scheme_text, rules) == scheme_expected
            assert scrub_log_text(out, rules) == out

        nested_newline = r"Authorization: Bearer abcdef123456\nBearer SECRETMARK42"
        for rules in (AUTH_STRICT, LOG_RULES_ALL):
            out = scrub_log_text(nested_newline, rules)
            assert out == "Authorization: Bearer ***", (rules, out)
            assert "SECRETMARK42" not in out
            assert reference_scrub_log_text(nested_newline, rules) == out
            assert scrub_log_text(out, rules) == out

        api_key_nested = r"?api_key=abc\tBearer SECRETMARK42"
        out = scrub_log_text(api_key_nested, LOG_RULES_ALL)
        assert "SECRETMARK42" not in out, out
        assert reference_scrub_log_text(api_key_nested, LOG_RULES_ALL) == out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    def test_literal_newline_escape_guards_inactive_anchor(self) -> None:
        text = r"Authorization: Bearer abcdef123456\nCookie: sid=SECRETMARK42"
        expected = "Authorization: Bearer ***"

        out = scrub_log_text(text, AUTH_STRICT)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected
        assert reference.reference_scrub_log_text_once(text, AUTH_STRICT) == expected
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
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected
        assert reference.reference_scrub_log_text_once(text, AUTH_STRICT) == expected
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
            assert reference_scrub_log_text(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == out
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
        assert reference_scrub_log_text(text, rules) == expected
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
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
            assert reference_scrub_log_text(text, AUTH_STRICT) == expected
            assert (
                reference.reference_scrub_log_text_once(text, AUTH_STRICT) == expected
            )
            assert scrub_log_text(out, AUTH_STRICT) == out
            assert _STRICT_ONE_SHOT.scrub(text) == expected
            assert _STRICT_ONE_SHOT.scrub(out) == out
            assert _STRICT_ONE_SHOT.find_spans(out) == []

    @pytest.mark.parametrize(
        "unit",
        [
            '"Authorization: x "" y" ' + '"authorization=x "" y" ',
            '"Authorization: x "" !" ' + '"authorization=x "" !" ',
            '"Authorization: x "":: 401 " ' + '"authorization=x "":: 401 " ',
            '"Authorization: Bearer "" " ' + '"authorization=Bearer "" " ',
            '"authorization=Bearer "" " ',
            '"authorization=x "":: 401 " ',
            '"authorization=Bearer "":: 401 " ',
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
    def test_mixed_delimiter_and_equals_credentials_match_reference(
        self, unit: str, count: int
    ) -> None:
        text = unit * count
        for rules in (LOG_RULES_ALL, AUTH_STRICT, ["auth_headers_strict", "cookie_headers"]):
            got = scrub_log_text(text, rules)
            assert got == reference_scrub_log_text(text, rules), (text, rules)
            assert scrub_log_text(got, rules) == got, (text, rules)

    def test_strict_tail_banks_saturated_across_delimiters_and_quotes_match_reference(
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
            assert got == reference_scrub_log_text(text, rules), (text, rules)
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
            assert got == reference_scrub_log_text(text, rules), (rules, got)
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
        assert reference_scrub_log_text(text, AUTH_STRICT) == want_strict
        assert reference.reference_scrub_log_text_once(text, AUTH_STRICT) == want_strict

        all_out = scrub_log_text(text, LOG_RULES_ALL)
        assert all_out == want_all
        assert "SECRETVALUE" not in all_out
        assert scrub_log_text(all_out, LOG_RULES_ALL) == all_out
        assert all_redactor.scrub(text) == want_all
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == want_all
        assert reference.reference_scrub_log_text_once(text, LOG_RULES_ALL) == want_all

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
            assert reference_scrub_log_text(text, rules) == expected
            assert reference.reference_scrub_log_text_once(text, rules) == expected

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
            assert reference_scrub_log_text(text, rules) == expected
            assert reference.reference_scrub_log_text_once(text, rules) == expected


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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
        assert reference_scrub_log_text(expected, rules) == expected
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
        assert (
            reference.reference_scrub_log_text_once(text, LOG_RULES_DEFAULT)
            == "Authorization: Bearer ***/***"
        )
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
                assert (
                    reference.reference_scrub_log_text_once(text, rules) == expected
                ), (text, rules)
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
                reference.reference_scrub_log_text(
                    "Authorization: Bearer X-Authorization:opaque_tok", rules
                )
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
        assert (
            reference.reference_scrub_log_text(glued_unicode, LOG_RULES_ALL)
            == "Authorization: Bearer ***"
        )
        glued_api = 'x-api-key: x\\cauthorization": Token Bearer secret123'
        for rules in ([*AUTH, *API_KEY], LOG_RULES_ALL):
            assert scrub_log_text(glued_api, rules) == "x-api-key: ***"
            assert reference.reference_scrub_log_text(glued_api, rules) == "x-api-key: ***"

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
                assert reference.reference_scrub_log_text(text, rules) == expected
                assert scrub_log_text(out, rules) == out

        nested_api = 'x-api-key: "Authorization: "Basic secret123'
        assert scrub_log_text(nested_api, LOG_RULES_ALL) == "x-api-key: ***"
        assert (
            reference.reference_scrub_log_text(nested_api, LOG_RULES_ALL)
            == "x-api-key: ***"
        )
        assert (
            scrub_log_text(nested_api, [*AUTH, *AUTH_STRICT])
            == 'x-api-key: "Authorization: "Basic ***'
        )
        assert (
            reference.reference_scrub_log_text(nested_api, [*AUTH, *AUTH_STRICT])
            == 'x-api-key: "Authorization: "Basic ***'
        )

        for unchanged in (
            '{"msg": "Authorization: "}',
            '{"msg": "Authorization: "} Basic secret123',
        ):
            for rules in (LOG_RULES_ALL, [*AUTH, *AUTH_STRICT]):
                assert scrub_log_text(unchanged, rules) == unchanged
                assert reference.reference_scrub_log_text(unchanged, rules) == unchanged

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
        assert reference_scrub_log_text(text, BARE_BEARER_STRICT) == expected, text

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
        assert reference_scrub_log_text(text, BARE_BEARER_STRICT) == expected, text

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
        assert reference_scrub_log_text(text, BARE_BEARER_STRICT) == text, text

    def test_bare_bearer_alone_keeps_non_pem_behavior(self) -> None:
        # The strict shape is a separate named rule, never a parameter of the
        # pinned `log:bare_bearer` non-PEM contract.
        for text in ("Bearer 1234567890", "Bearer SECRETTOKENVALUE", "Bearer ------"):
            assert reference_scrub_log_text(text, BARE_BEARER) == text, text
            assert scrub_log_text(text, BARE_BEARER) is text, text
        assert scrub_log_text("Bearer SECRETTOKENVALUE", BARE_BEARER_STRICT) == "Bearer ***"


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
        assert reference_scrub_log_text(text, API_KEY) == expected, text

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
        assert reference_scrub_log_text(text, API_KEY) == text, text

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
        assert reference_scrub_log_text(text, API_KEY) == expected, text
        # One call is a fixed point, and a value the lane leaves alone comes
        # back as the same object.
        assert scrub_log_text(expected, API_KEY) == expected, expected
        assert reference_scrub_log_text(expected, API_KEY) == expected, expected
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
                assert reference_scrub_log_text(text, API_KEY) == expected, text
                assert reference.reference_scrub_log_text_once(text, API_KEY) == expected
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
        assert reference_scrub_log_text(text, API_KEY) == out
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
        assert reference.reference_scrub_log_text_once(text, LOG_RULES_ALL) == expected
        assert scrub_log_text(expected, LOG_RULES_ALL) == expected

    def test_comma_ows_masking_stays_opt_in_and_leaves_the_strict_lane_alone(self) -> None:
        for text in (
            "x-api-key: k1, k2",
            "x-api-key: k1, k2 request_id=abc",
            "x-api-key: ***, k2 request_id=abc",
        ):
            assert scrub_log_text(text, LOG_RULES_DEFAULT) is text, text
            assert reference_scrub_log_text(text, LOG_RULES_DEFAULT) == text, text
        list_text = "x-api-key: k1, k2 request_id=abc"
        assert scrub_log_text(list_text, LOG_RULES_ALL) == "x-api-key: *** request_id=abc"
        assert (
            reference_scrub_log_text(list_text, LOG_RULES_ALL)
            == "x-api-key: *** request_id=abc"
        )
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
            assert reference_scrub_log_text(text, AUTH_STRICT) == expected, text

    def test_a_leading_correlation_token_survives_masking_the_rest_of_the_value(self) -> None:
        text = "x-api-key: github~abc1234def56 trailing"

        masked = scrub_log_text(text, API_KEY)

        assert masked == "x-api-key: github~abc1234def56 ***"
        assert reference_scrub_log_text(text, API_KEY) == masked
        assert scrub_log_text(masked, API_KEY) == masked

    def test_the_cookie_lane_masks_whole_before_the_api_key_lane_runs(self) -> None:
        # The pass placement is load-bearing: the cookie value masks whole
        # first, so the api-key text inside it is never rescanned.
        text = "Cookie: sid=1; x-api-key=secret"
        assert scrub_log_text(text, COOKIE + API_KEY) == "Cookie: ***"
        assert reference_scrub_log_text(text, COOKIE + API_KEY) == "Cookie: ***"
        assert scrub_log_text(text, API_KEY) == "Cookie: sid=1; x-api-key=***"

    def test_the_lane_stays_opt_in(self) -> None:
        text = "x-api-key: sk-example-token-value"
        assert scrub_log_text(text, LOG_RULES_DEFAULT) is text
        assert scrub_log_text(text, LOG_RULES_ALL) == "x-api-key: ***"
        assert scrub_log_text(text) is text

    def test_closer_led_values_mask_and_empty_closer_frames_stay(self) -> None:
        for text in ("x-api-key: )sk-live-1", "x-api-key: ) SECRETMARK42"):
            assert scrub_log_text(text, API_KEY) == "x-api-key: ***", text
            assert reference_scrub_log_text(text, API_KEY) == "x-api-key: ***", text
            assert scrub_log_text(text, LOG_RULES_ALL) == "x-api-key: ***", text
            assert reference_scrub_log_text(text, LOG_RULES_ALL) == "x-api-key: ***", text
        masked = "x-api-key: ***"
        assert scrub_log_text(masked, API_KEY) is masked
        assert scrub_log_text(masked, LOG_RULES_ALL) == masked
        for empty in ("(x-api-key: )", "(x-api-key: ) status=200", "x_api_key=&next=1"):
            assert scrub_log_text(empty, API_KEY) is empty, empty
            assert reference_scrub_log_text(empty, API_KEY) == empty, empty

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
                        assert reference_scrub_log_text(text, rules) == expected
                        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
                        assert reference_scrub_log_text(text, rules) == expected
                        assert reference.reference_scrub_log_text_once(text, rules) == expected
                        assert scrub_log_text(out, rules) == out
                    known = f"GET https://x/v1{prefix}{display}=Bearer tok123 rejected"
                    known_expected = f"GET https://x/v1{prefix}{display}=Bearer *** rejected"
                    for rules in auth_rule_sets:
                        out = scrub_log_text(known, rules)
                        assert out == known_expected, (known, rules)
                        assert reference_scrub_log_text(known, rules) == known_expected
                        assert (
                            reference.reference_scrub_log_text_once(known, rules)
                            == known_expected
                        )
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
                assert reference_scrub_log_text(text, rules) == expected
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
            assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
            assert reference.reference_scrub_log_text_once(text, LOG_RULES_ALL) == expected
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
        assert reference_scrub_log_text(compact, LOG_RULES_ALL) == compact_out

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
                assert reference_scrub_log_text(text, rules) == expected
                assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == out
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
        assert reference.reference_scrub_log_text_once(text, LOG_RULES_ALL) == expected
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
        assert reference_scrub_log_text(escaped, rules) == expected
        assert reference.reference_scrub_log_text_once(escaped, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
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
        assert reference_scrub_log_text(text, rules) == expected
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
        assert reference_scrub_log_text(text, rules) == out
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
        assert reference_scrub_log_text(text, rules) == expected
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
        assert reference_scrub_log_text(text, AUTH_STRICT) == expected
        assert reference.reference_scrub_log_text_once(text, AUTH_STRICT) == expected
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
            assert reference_scrub_log_text(text, rules) == out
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
        assert reference.reference_scrub_log_text_once(text, LOG_RULES_ALL) == expected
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
        assert reference.reference_scrub_log_text_once(text, LOG_RULES_ALL) == expected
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
        assert reference.reference_scrub_log_text_once(text, LOG_RULES_ALL) == expected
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
        assert reference.reference_scrub_log_text_once(text, LOG_RULES_ALL) == expected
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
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
            assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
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
        assert reference_scrub_log_text(text, rules) == out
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
            assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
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
            assert reference_scrub_log_text(text, LOG_RULES_ALL) == out
            assert scrub_log_text(out, LOG_RULES_ALL) == out
        malformed = repr('{\n  "msg": "password=SECRETMARK42"\n  }, broken}')
        out = scrub_log_text(malformed, LOG_RULES_ALL)

        assert "SECRETMARK42" not in out
        assert out == '\'{\\n  "msg": "password=***'
        assert reference_scrub_log_text(malformed, LOG_RULES_ALL) == out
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == scrub_log_text(
            text, LOG_RULES_ALL
        )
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
        assert reference.reference_scrub_log_text_once(text, LOG_RULES_ALL) == expected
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
        assert reference.reference_scrub_log_text_once(text, LOG_RULES_ALL) == expected
        assert scrub_log_text(out, LOG_RULES_ALL) == out

        trailing = text + " tail"
        trailing_out = scrub_log_text(trailing, LOG_RULES_ALL)

        assert trailing_out == expected + " tail"
        assert reference_scrub_log_text(trailing, LOG_RULES_ALL) == expected + " tail"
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == wanted
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    def test_conninfo_nested_mixed_serializer_credential_siblings_fail_closed(self) -> None:
        text = json.dumps(
            {"msg": "password=SECRETMARK41", "token": "SECRETMARK42"}, indent=2
        )
        text = repr(json.dumps(repr(text)))

        out = scrub_log_text(text, LOG_RULES_ALL)

        assert "SECRETMARK41" not in out
        assert "SECRETMARK42" not in out, (text, out)
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == out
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    def test_conninfo_serialized_missing_comma_credential_sibling_fails_closed(self) -> None:
        text = json.dumps(
            '{"msg": "password=SECRETMARK41" "token": "SECRETMARK42"}'
        )

        out = scrub_log_text(text, LOG_RULES_ALL)

        assert "SECRETMARK41" not in out
        assert "SECRETMARK42" not in out
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    def test_conninfo_repr_serialized_pretty_credential_siblings_fail_closed(self) -> None:
        inner = json.dumps(
            {"msg": "password=SECRETMARK41", "token": "SECRETMARK42"}, indent=2
        )
        text = repr(json.dumps(inner))

        out = scrub_log_text(text, LOG_RULES_ALL)

        assert "SECRETMARK41" not in out
        assert "SECRETMARK42" not in out
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == out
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
            assert reference_scrub_log_text(text, LOG_RULES_ALL) == wanted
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == wanted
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == out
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    def test_quoted_conninfo_leg_clamps_wrapper_consistently_with_reference(self) -> None:
        text = r'\"password="foo\"bar"'
        expected = r'\"password=***'
        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == expected
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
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
        assert reference_scrub_log_text(text, rules) == text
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
                    assert reference_scrub_log_text(text, rules) == wanted
                    assert reference.reference_scrub_log_text_once(text, rules) == wanted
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
                assert reference_scrub_log_text(text, rules) == expected
                assert reference.reference_scrub_log_text_once(text, rules) == expected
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
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
        assert reference.reference_scrub_log_text_once(text, LOG_RULES_ALL) == expected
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
            assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
            assert reference.reference_scrub_log_text_once(text, LOG_RULES_ALL) == expected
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
                    assert reference_scrub_log_text(text, rules) == expected
                    assert reference.reference_scrub_log_text_once(text, rules) == expected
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
            assert reference_scrub_log_text(wrapped, LOG_RULES_ALL) == out
            assert reference.reference_scrub_log_text_once(wrapped, LOG_RULES_ALL) == out
            assert scrub_log_text(out, LOG_RULES_ALL) == out

    def test_empty_uri_query_value_inside_enclosing_wrapper_preserves_wrapper_and_sibling(
        self,
    ) -> None:
        json_text = '{"url": "https://x?api_key=", "next": "ok"}'
        for rules in (API_KEY, LOG_RULES_ALL, ["uri_query_creds_extended"], None):
            out = scrub_log_text(json_text, rules)
            assert out == json_text, (rules, out)
            assert json.loads(out) == {"url": "https://x?api_key=", "next": "ok"}
            assert reference_scrub_log_text(json_text, rules) == json_text
            assert scrub_log_text(out, rules) == out

        shell_text = "curl 'https://x?api_key=' -H foo"
        for rules in (API_KEY, LOG_RULES_ALL):
            out = scrub_log_text(shell_text, rules)
            assert out == shell_text, (rules, out)
            assert reference_scrub_log_text(shell_text, rules) == shell_text
            assert scrub_log_text(out, rules) == out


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
        assert reference_scrub_log_text(text, COOKIE) == expected, text
        # Strict 1-round fixed point: re-scrubbing returns the original object.
        assert scrub_log_text(masked, COOKIE) is masked, masked

    def test_bare_cookie_parenthesis_quote_requires_a_complete_repr_tail(self) -> None:
        text = "Cookie: sid=abc')secret"

        assert scrub_log_text(text, COOKIE) == "Cookie: ***"
        assert reference_scrub_log_text(text, COOKIE) == "Cookie: ***"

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
        assert reference_scrub_log_text(text, COOKIE) == expected, text
        if secret is not None:
            assert secret not in masked, (text, masked)
        assert scrub_log_text(masked, COOKIE) is masked, masked
        assert reference.reference_scrub_log_text_once(text, COOKIE) == expected, text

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
        assert reference_scrub_log_text(text, COOKIE) == out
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
        assert reference_scrub_log_text(text, COOKIE) == text, text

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
        assert reference_scrub_log_text(text) == expected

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
            assert reference_scrub_log_text(text, rules) == expected, (rules, text)
            assert json.loads(masked) == parsed_expected, masked
            assert scrub_log_text(masked, COOKIE) is masked, masked

    def test_cookie_headers_preserve_python_repr_records(self) -> None:
        text = "{'msg': 'hdr Cookie: theme=\"dark\", session=SECRET', 'user': 'ada'}"
        expected = "{'msg': 'hdr Cookie: ***', 'user': 'ada'}"

        masked = scrub_log_text(text, COOKIE)

        assert masked == expected
        assert reference_scrub_log_text(text, COOKIE) == expected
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
        assert scrubbed_jsonl == reference_scrub_log_text(jsonl)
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
            assert reference_scrub_log_text(text, COOKIE) == expected, text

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
    def test_bare_cookie_line_tail_memo_boundaries_match_reference(
        self, text: str
    ) -> None:
        for rules in (COOKIE, LOG_RULES_ALL, ["auth_headers_strict", "cookie_headers"]):
            got = scrub_log_text(text, rules)
            assert got == reference_scrub_log_text(text, rules), (text, rules)
            assert scrub_log_text(got, rules) == got, (text, rules)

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
    def test_repeated_stateful_bare_cookie_shapes_match_reference(
        self, unit: str, count: int
    ) -> None:
        text = unit * count
        for rules in (COOKIE, LOG_RULES_ALL, ["auth_headers_strict", "cookie_headers"]):
            got = scrub_log_text(text, rules)
            assert got == reference_scrub_log_text(text, rules), (text, rules)
            assert scrub_log_text(got, rules) == got, (text, rules)

    @pytest.mark.parametrize(
        "unit",
        [
            '"Authorization: Bearer "" " ',
            '"Authorization: Bearer "":: 401 " ',
            '"Authorization: x ""! " ',
            '"Authorization: x "" !" ',
            '"Authorization: x "" y" ',
            '"Authorization: x "" ! " ',
            '"x-api-key: "":: 401 " ',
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
    def test_repeated_outer_quoted_empty_credential_shapes_match_reference(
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
            assert got == reference_scrub_log_text(text, rules), (text, rules)
            assert scrub_log_text(got, rules) == got, (text, rules)

    def test_strict_tail_landing_quote_rejection_matches_reference(self) -> None:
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
            assert scrub_log_text(text, expected_rules) == expected
            for rules in rule_sets:
                got = scrub_log_text(text, rules)
                assert got == reference_scrub_log_text(text, rules), (text, rules)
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
            assert got == reference_scrub_log_text(replay_text, rules), rules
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
    def test_repeated_bare_cookie_stateful_boundaries_match_reference(
        self, unit: str, count: int
    ) -> None:
        text = unit * count
        for rules in (COOKIE, LOG_RULES_ALL, ["auth_headers_strict", "cookie_headers"]):
            got = scrub_log_text(text, rules)
            assert got == reference_scrub_log_text(text, rules), (text, rules)
            assert scrub_log_text(got, rules) == got, (text, rules)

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
            assert reference_scrub_log_text(text, OAUTH) == text, text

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
        assert reference_scrub_log_text(text) == expected_default, text
        assert scrub_log_text(text, LOG_RULES_ALL) == expected_all, text
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected_all, text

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
        assert reference_scrub_log_text(text, OAUTH) == expected, text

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
        assert reference_scrub_log_text(text, OAUTH) == got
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
        assert reference_scrub_log_text(text, rules) == got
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
        assert reference_scrub_log_text(text, rules) == expected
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
        assert reference_scrub_log_text(text) == expected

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
        actual = scrub_log_text(text, OAUTH)
        default_actual = scrub_log_text(text)
        reference_actual = reference_scrub_log_text(text, OAUTH)
        default_reference = reference_scrub_log_text(text)

        assert (actual, default_actual, reference_actual, default_reference) == (
            (expected,) * 4
        )

    @pytest.mark.parametrize("secret", ['se"}cret', '"]secret'])
    def test_double_encoded_json_secrets_with_structural_content_mask_whole(
        self, secret: str
    ) -> None:
        text = json.dumps(json.dumps({"client_secret": secret}))
        expected = json.dumps('{"client_secret": "***"}')

        assert scrub_log_text(text, OAUTH) == expected
        assert scrub_log_text(text) == expected
        assert reference_scrub_log_text(text, OAUTH) == expected
        assert reference_scrub_log_text(text) == expected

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
        assert reference_scrub_log_text(text, OAUTH) == expected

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
        assert reference_scrub_log_text(text, OAUTH) == expected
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
        assert reference_scrub_log_text(text, PRESIGNED) == "Signature=***\u017f"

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
            assert reference_scrub_log_text(text, PRESIGNED) == expected, text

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
            assert reference_scrub_log_text(text, PRESIGNED) == expected, text
            assert reference_scrub_log_text(text) == expected, text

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
            assert reference_scrub_log_text(text, PRESIGNED) == text, text
            assert reference_scrub_log_text(text) == text, text
        masked_sig = "?sig=***"
        assert scrub_log_text(masked_sig, PRESIGNED) is masked_sig
        assert scrub_log_text(masked_sig) == masked_sig
        assert reference_scrub_log_text(masked_sig, PRESIGNED) == masked_sig
        assert reference_scrub_log_text(masked_sig) == masked_sig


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


@st.composite
def _cookie_framing_texts(draw: st.DrawFn) -> str:
    """Structured `frames x value-pieces x tails` generator so most examples
    trigger `cookie_headers` masking and exercise every framing, escape, and
    termination branch alongside prose/prefix rejections."""
    frame_kind = draw(
        st.sampled_from(
            [
                "bare",
                "bare_json",
                "bare_repr",
                "quoted",
                "escaped",
                "wrapper",
                "prose_or_near_miss",
            ]
        )
    )
    header = draw(
        st.sampled_from(["Cookie", "Set-Cookie", "cookie", "set-cookie", "SET-COOKIE"])
    )
    sp_before = draw(st.sampled_from(["", " ", "\t"]))
    sp_after = draw(st.sampled_from(["", " ", "\t"]))
    cookie_head = draw(
        st.sampled_from(["sid=", "__Host-a.b=", "empty=", "$Version=", "a~b+c=", "token="])
    )
    body_pieces = draw(
        st.lists(
            st.sampled_from(
                [
                    "abc",
                    "; ",
                    ", ",
                    "=",
                    '"abc"',
                    "'abc'",
                    r'\"abc\"',
                    r"\'abc\'",
                    "\\",
                    "\\\\",
                    r"\n",
                    r"\r",
                    r"\r\n",
                    "\n",
                    "\r\n",
                    r'\"',
                    r"\'",
                    '"',
                    "'",
                    "é",
                    r"\é",
                    "a=1; b=2",
                    "Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/",
                ]
            ),
            min_size=0,
            max_size=5,
        )
    )
    val = cookie_head + "".join(body_pieces)

    if frame_kind == "bare":
        prefix = draw(
            st.sampled_from(["", "Host: a\r\n", "req ", r"\n", r"\r\n", r"\t", r"\\n"])
        )
        tail = draw(
            st.sampled_from(
                [
                    "",
                    "\nNext: ok",
                    "\r\nNext: ok",
                    r"\nNext: ok",
                    r"\r\nNext: ok",
                    r"\rNext: ok",
                ]
            )
        )
        return f"{prefix}{header}{sp_before}:{sp_after}{val}{tail}"

    if frame_kind == "bare_json":
        lead = draw(st.sampled_from(["request had ", "inbound headers: ", "hdr "]))
        close = draw(
            st.sampled_from(
                [
                    '","level":"INFO"}',
                    '"}',
                    '", "other"]',
                    '"]',
                    '" }',
                    '"  ,"level":"INFO"}',
                    '"\n}',
                ]
            )
        )
        opener = '["' if close.endswith("]") else '{"msg":"'
        return f"{opener}{lead}{header}{sp_before}:{sp_after}{val}{close}"

    if frame_kind == "bare_repr":
        lead = draw(st.sampled_from(["req ", "headers: "]))
        close = draw(st.sampled_from(["', 'level': 'INFO'}", "'}", "', 'other']", "']"]))
        opener = "['" if close.endswith("]") else "{'msg': '"
        return f"{opener}{lead}{header}{sp_before}:{sp_after}{val}{close}"

    if frame_kind == "quoted":
        q = draw(st.sampled_from(['"', "'"]))
        close_tail = draw(
            st.sampled_from([f'{q}, "ok": 1}}', f"{q}}}", f"{q}", "\nNext: ok", ""])
        )
        return f"{{{q}{header}{q}{sp_before}:{sp_after}{q}{val}{close_tail}"

    if frame_kind == "escaped":
        q = draw(st.sampled_from(['"', "'"]))
        eq = f"\\{q}"
        close_tail = draw(
            st.sampled_from(
                [eq, f'{eq}, "level":"INFO"}}', f"{eq}\nNext: ok", r"\nNext: ok", ""]
            )
        )
        return f"{eq}{header}{eq}{sp_before}:{sp_after}{eq}{val}{close_tail}"

    if frame_kind == "wrapper":
        q = draw(st.sampled_from(['"', "'"]))
        prefix = draw(st.sampled_from(["", "curl -H ", "Error(", '{"msg":', "["]))
        close_tail = draw(
            st.sampled_from(
                [
                    f"{q} https://example.com",
                    f"{q})",
                    f'{q},"level":"INFO"}}',
                    f"{q}]",
                    f"{q}",
                    "",
                ]
            )
        )
        return f"{prefix}{q}{header}{sp_before}:{sp_after}{val}{close_tail}"

    return draw(
        st.sampled_from(
            [
                f"X-{header}:{sp_after}{val}",
                f"my-{header}:{sp_after}{val}",
                f"accept_{header}:{sp_after}{val}",
                f"{header}2:{sp_after}{val}",
                f"{header}:{sp_after}chocolate chip",
                f"{header}:{sp_after}***",
                f"{header}:{sp_after}=bad",
                f'{{"{header}": "enabled"}}',
            ]
        )
    )


class TestProtocolAdversarialDifferential:
    """Structured attacks on the protocol scanners' exact span semantics.

    Random text almost never spells these long anchors. These generated
    neighborhoods put quote frames, whitespace, nested token heads, and
    trailing boundaries next to one another and check the public extension
    against the ticket's independent regex oracle.
    """

    def test_auth_header_quote_frames_and_value_boundaries(self) -> None:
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
            ["abc123", "a,b", "a\\b", ""],
            ["", '\\"', ",next", " tail"],
        ):
            text = f"{key}:{after_colon}{value_quote}{scheme}{separator}{value}{tail}"
            assert scrub_log_text(text, AUTH) == reference_scrub_log_text(text, AUTH), text

    @given(_cookie_framing_texts())
    @settings(max_examples=1_500, deadline=None, derandomize=True)
    def test_cookie_header_quote_frames_and_value_boundaries(self, text: str) -> None:
        actual = scrub_log_text(text, COOKIE)
        expected = reference_scrub_log_text(text, COOKIE)
        assert actual == expected, text
        assert scrub_log_text(actual, COOKIE) == actual, actual

    def test_oauth_quote_frames_and_delimiter_boundaries(self) -> None:
        for key, key_quote, before, delim, after, value_quote, value, tail in itertools.product(
            ["access_token", "REFRESHTOKEN"],
            ["{}", '"{}"', "'{}'", '\\"{}\\"'],
            ["", " ", "\t"],
            ["=", ":"],
            ["", " ", "\t"],
            ["", '"', "'", '\\"', "\\'"],
            ["abc123", "a&b", "a\\b", ""],
            ["", '\\"', "&next=2", " tail"],
        ):
            framed_key = key_quote.format(key)
            text = f"{framed_key}{before}{delim}{after}{value_quote}{value}{tail}"
            assert scrub_log_text(text, OAUTH) == reference_scrub_log_text(text, OAUTH), text

    def test_jwt_failed_candidates_and_trailing_boundaries(self) -> None:
        segment_tails = [
            "a" * 9,
            "a" * 10,
            "eyJ" + "a" * 7,
            "eyJ" + "a" * 8,
            "aeyJ" + "a" * 7,
        ]
        third_segments = [
            "a" * 9,
            "a" * 10,
            "a" * 10 + "-",
            "a" * 10 + "-x",
            "-" + "a" * 10,
            "a" * 5 + "-" + "a" * 5,
            "eyJ" + "a" * 7,
        ]
        for prefix, first, second, third, following in itertools.product(
            ["", "x", "-", "é", "."],
            segment_tails,
            segment_tails,
            third_segments,
            ["", "x", "-", ".", "é", " ", "_"],
        ):
            text = f"{prefix}eyJ{first}.eyJ{second}.{third}{following}"
            assert scrub_log_text(text, JWT) == reference_scrub_log_text(text, JWT), text

    @given(
        st.lists(
            st.sampled_from(
                [
                    "eyJ",
                    "a" * 9,
                    "a" * 10,
                    "a" * 11,
                    "-",
                    "_",
                    ".",
                    "x",
                    "é",
                    " ",
                ]
            ),
            min_size=1,
            max_size=24,
        )
    )
    @settings(max_examples=2_000, deadline=None)
    def test_jwt_nested_candidates_across_multiple_tokens(self, pieces: list[str]) -> None:
        text = "".join(pieces)
        assert scrub_log_text(text, JWT) == reference_scrub_log_text(text, JWT), text

    def test_presigned_signature_anchors_and_raw_base64_tails(self) -> None:
        for name, prefix, value, tail in itertools.product(
            ["X-Amz-Signature", "X-Amz-Security-Token", "X-Goog-Signature", "signature", "sig"],
            ["", "x", "-", "_", "é", "?", "&", ";"],
            ["abc", "", "a+b", "a/b", "a=b", "a%2Bb", "é"],
            ["", "&x=1", ";x=1", "+tail"],
        ):
            text = f"{prefix}{name}={value}{tail}"
            assert scrub_log_text(text, PRESIGNED) == reference_scrub_log_text(text, PRESIGNED), (
                text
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
    def test_protocol_names_match_the_oracles_unicode_case_folds(
        self, text: str, rules: list[str]
    ) -> None:
        actual = scrub_log_text(text, rules)
        expected = reference_scrub_log_text(text, rules)
        assert actual == expected, (text, actual, expected)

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
        # Exact outputs, not just oracle equality: a guard bug shared with
        # the oracle would otherwise pass the differential silently.
        assert scrub_log_text(text, AUTH) == expected, text
        assert reference_scrub_log_text(text, AUTH) == expected, text

    def test_double_quoted_conninfo_runs_and_escapes(self) -> None:
        for anchor, open_run, body, close_run in itertools.product(
            ["password = ", "?password=", "host=db pwd\t=\t"],
            ['"' * n for n in range(5)],
            ["a", "a b", "a\\\"b", 'a""b'],
            ['"' * n for n in range(5)],
        ):
            text = f"{anchor}{open_run}{body}{close_run}"
            assert scrub_log_text(text) == reference_scrub_log_text(text), text


class TestConninfoPassEdgeCases:
    """Adversarial lanes for the conninfo pass under its four names
    (the extended key set included): near-miss names, the value grammar's
    documented swallow seam, bit algebra, and the identity discipline.
    All green pins: these are the attacks the pass survives."""

    def test_near_miss_names_never_extend_past_the_name(self) -> None:
        # The name must END exactly at the `=`: plurals and suffixed
        # spellings are different words, and the shorter name's anchor
        # would sit on a word char inside the longer one anyway.
        for name in (
            "signature",
            "keys",
            "tokens",
            "secrets",
            "apikey2",
            "authorize",
            # `oauth_token`/`auth_token` were once documented near-misses
            # here; the evidenced `_token` family joined the extended set
            # (the closed-set widening) and both mask now.
            "xkey",
            "pwx",
            "pw2",
        ):
            text = f"?{name}=v"
            assert scrub_log_text(text, ["uri_query_creds_extended"]) is text, name

    @pytest.mark.parametrize(
        ("text", "rules"),
        [
            ("?pa\u017fsword=secret", ["uri_query_creds"]),
            ("?pa\u017fsword=secret", ["uri_query_creds_extended"]),
            ("?pa\u017fsword=secret", ["uri_query_creds_bare"]),
            ("pa\u017fsword=secret", ["libpq_conninfo_creds"]),
            ("pa\u017fsword=secret", ["uri_query_creds_bare"]),
            ("?ap\u0131_key=secret", ["uri_query_creds_extended"]),
            ("?ap\u0130_key=secret", ["uri_query_creds_extended"]),
            ("?ap\u0131_key=secret", ["uri_query_creds_bare"]),
            ("\u212aey=secret", ["uri_query_creds_bare"]),
            ("?pa\u017fsword=secret", list(LOG_RULES_ALL)),
            ("pa\u017fsword=secret", list(LOG_RULES_ALL)),
            ("?ap\u0131_key=secret", list(LOG_RULES_ALL)),
        ],
    )
    def test_unicode_case_folds_do_not_match_conninfo_names(
        self, text: str, rules: list[str]
    ) -> None:
        # Credential parameter names use ASCII-only case folding in both the
        # live scanner (`eq_ignore_ascii_case`) and the oracle (`(?a:...)`).
        assert scrub_log_text(text, rules) is text
        assert reference_scrub_log_text(text, rules) == text

    def test_fragment_hash_rides_inside_the_value_span(self) -> None:
        # The unquoted value runs to whitespace/`&` — a `#` is VALUE
        # content (the caller's URL splitting owns the fragment), so the
        # whole `abc#password=zz` span masks: over-redaction, and the
        # swallowed `password=` site never needs its own pass.
        assert scrub_log_text("?sig=abc#password=zz") == "?sig=***"
        assert scrub_log_text("?sig=abc#password=zz", ["uri_query_creds_extended"]) == (
            "?sig=***"
        )

    def test_the_value_swallow_fragment_seam_is_pre_existing_and_documented(self) -> None:
        # The documented by-design fragment class (docs/api.md's warning):
        # an earlier credential's unquoted value eats a LATER credential's
        # masking opportunity when no whitespace/`&` intervenes, and the
        # value grammar can split a libpq quoted leg at its internal
        # space, leaving the tail verbatim. PRE-EXISTING on the shared
        # six (main: `?password=AKIA...host=PASSWORD='hun ter2'` ->
        # `?password=*** ter2'`); the extended set only reaches the seam
        # from more anchors. Pinned as-is: do not reorder to "fix".
        assert scrub_log_text("?password=AKIAIOSFODNN7EXAMPLEhost=PASSWORD='hun ter2'") == (
            "?password=*** ter2'"
        )
        assert scrub_log_text("?sig=AKIAIOSFODNN7EXAMPLEhost=PASSWORD='q q'") == (
            "?sig=*** q'"
        )

    def test_bit_32_composes_with_secret_tokens_after_it(self) -> None:
        # The conninfo pass (bit 4/32 anchors) runs BEFORE
        # secret_tokens (bit 16), so a secret-token span inside a
        # conninfo value never gets its own mask (the whole value is
        # already `***`), and the conninfo `***` splice is never
        # re-caught by anything after it. Pinned end to end.
        text = "?sig=xoxb-12345678901234567890&password=ghe_16abcdefghijkmnopqr"
        fused = scrub_log_text(text)
        assert fused == "?sig=***&password=***"
        # The lone bits still map to their own lanes in composition.
        assert scrub_log_text(
            text, ["uri_query_creds_extended", "secret_tokens"]
        ) == scrub_log_text(text)
        assert scrub_log_text(
            text, ["uri_query_creds", "secret_tokens"]
        ) == "?sig=xoxb-12345678901234567890&password=***"

    def test_the_extended_rule_alone_is_idempotent_on_its_own_masks(self) -> None:
        # The `***` splice re-matches its own value class, so the first
        # call already returns a value-equal fixed point.
        once = scrub_log_text("?key=a b?sig=c", ["uri_query_creds_extended"])
        assert once == "?key=*** b?sig=***"
        assert scrub_log_text(once, ["uri_query_creds_extended"]) == once

    def test_extended_names_at_text_start_and_after_punctuation(self) -> None:
        # The lookbehind grammar keeps the shared six, but the QUERY
        # anchor only needs the IMMEDIATELY preceding char to be ?/&:
        # punctuation and multi-char prefixes never fire, single ?/& runs do.
        for pre in ("?", "&&", "??", "?&", "&?"):
            assert scrub_log_text(f"{pre}sig=v", ["uri_query_creds_extended"]) == (
                f"{pre}sig=***"
            ), pre
        for pre in ("=", " ", "-", "0", "_", ":"):
            assert scrub_log_text(f"{pre}sig=v", ["uri_query_creds_extended"]) == (
                f"{pre}sig=v"
            ), pre

    def test_long_values_and_long_names_terminate(self) -> None:
        # The O(longest name) name walk per `=` over a 100KB single token:
        # linear, no superlinear blowup, correct mask.
        text = "?" + "a" * 100_000 + "&sig=" + "b" * 100_000
        out = scrub_log_text(text, ["uri_query_creds_extended"])
        assert out == "?" + "a" * 100_000 + "&sig=***"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # The mask keeps the canonical punctuation that follows it: the
            # unquoted value class runs to whitespace or `&`, so without the
            # rule the next round would swallow it and change the value.
            ("access_token=***, next=1", "access_token=***, next=1"),
            ("access_token=***; next=1", "access_token=***; next=1"),
            ("?pwd=***, next=1", "?pwd=***, next=1"),
            ("?pwd=***; next=1", "?pwd=***; next=1"),
            ("?pwd=***,&x=1", "?pwd=***,&x=1"),
            ("?pwd=***;&x=1", "?pwd=***;&x=1"),
            ("password=***, next=1", "password=***, next=1"),
            # A rendered repr's closers, with an optional trailing separator.
            ("dict(password='secret')", "dict(password=***)"),
            ("dict(password='secret'), next=1", "dict(password=***), next=1"),
            ("[password=***]", "[password=***]"),
            # Anything else after the mask is value content: the whole run
            # masks and the pass fails closed.
            ("?pwd=***,next=1", "?pwd=***"),
            ("?pwd=***,secret", "?pwd=***"),
            ("?pwd=***),secret", "?pwd=***"),
            ('?pwd=***,"next=1"', "?pwd=***"),
        ],
    )
    def test_an_already_masked_value_keeps_only_its_canonical_suffix(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, list(LOG_RULES_ALL)) == expected
        assert reference_scrub_log_text(text, list(LOG_RULES_ALL)) == expected

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("?pwd=***, next=1", "?pwd=***, next=1"),
            ("?pwd=***;&x=1", "?pwd=***;&x=1"),
            ("?password=***), next=1", "?password=***), next=1"),
            ("?pwd=***),secret", "?pwd=***"),
        ],
    )
    def test_each_conninfo_rule_owns_the_same_suffix_rule(
        self, text: str, expected: str
    ) -> None:
        # The four names share one pass, so every selection that can reach the
        # value applies the same rule.
        for rules in (LIBPQ, URI_QUERY, URI_QUERY_BARE):
            assert scrub_log_text(text, rules) == expected, (text, rules)

    def test_a_quoted_leg_whose_interior_is_one_correlation_token_is_preserved(
        self,
    ) -> None:
        for text in (
            f"password='{AWS_TOKEN}'",
            f'password="{AWS_TOKEN}"',
            f"?pwd='{SLACK_TOKEN}', next=1",
        ):
            assert scrub_log_text(text, LIBPQ) is text, text
        # The composite value still masks: the quotes do not exempt material
        # beside the token.
        assert scrub_log_text(f"password='x{AWS_TOKEN}'", LIBPQ) == "password=***"

    def test_an_unquoted_value_that_is_one_correlation_token_is_preserved(
        self,
    ) -> None:
        for text in (
            f"password={AWS_TOKEN}",
            f"?pwd={AWS_TOKEN}",
            f"?pwd={AWS_TOKEN}, next=1",
            f"access_token={AWS_TOKEN}&next=1",
        ):
            assert scrub_log_text(text, list(LOG_RULES_ALL)) is text, text
        assert (
            scrub_log_text(f"?pwd={AWS_TOKEN}, password=real", list(LOG_RULES_ALL))
            == f"?pwd={AWS_TOKEN}, password=***"
        )
        # A glued suffix is value content, so the value masks whole.
        assert scrub_log_text(f"password={AWS_TOKEN}secret", LIBPQ) == "password=***"
        # A correlation token is not one of the secret surface's heads without
        # the real prefix: the key rule still masks an uncomposed lookalike.
        assert (
            scrub_log_text(f"password=AIDA~{AWS_TOKEN[5:]}", LIBPQ)
            == "password=***"
        )

    def test_a_near_miss_equals_flood_never_fires_and_borrows(self) -> None:
        # Every `=` in the flood triggers the full longest-first name walk
        # and fails it (the `key` tail of `xkey` anchors on the word char
        # `x`, never `?`/`&`; `pwd2`/`signature` end on a char no name
        # ends on), so nothing fires over 75k near-miss `=`s and the pass
        # is the identity borrow, byte for byte. The measured complexity
        # ceiling for this shape is the timing lane's `extended-eq-flood`
        # cell in tests/test_scrub_log_text_parity.py.
        text = "xkey=v&pwd2=q&signature=s&" * 25_000
        assert scrub_log_text(text, ["uri_query_creds_extended"]) is text

    def test_truncated_escaped_quote_conninfo_tail_matches_reference(self) -> None:
        text = '{"url":"https://x?password=secret\\"'
        expected = '{"url":"https://x?password=***\\"'

        out = scrub_log_text(text)

        assert out == expected
        assert "secret" not in out
        assert reference_scrub_log_text(text) == expected
        assert scrub_log_text(out) == out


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
        assert reference_scrub_log_text(once) == once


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
    interaction: the fail-closed deletion eats it, differentially pinned,
    excluded here so the template properties below pin the VALUE classes in
    isolation)."""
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

    @given(_ANY_TEXT)
    @settings(max_examples=300)
    def test_the_extended_rule_matches_the_reference(self, text: str) -> None:
        # Oracle parity on the single extended lane, over the same raw
        # alphabet the whole-chain hypothesis lanes run.
        assert scrub_log_text(text, ["uri_query_creds_extended"]) == (
            reference_scrub_log_text(text, ["uri_query_creds_extended"])
        )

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
        public value is the fixed point: a second call returns it unchanged,
        and the oracle agrees."""
        text = "x://u:p&pwd=a/b&x@h"
        once = scrub_log_text(text)
        assert once == "x://u:***@h"
        assert scrub_log_text(once) == once
        assert once == reference_scrub_log_text(text)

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
        assert once == reference_scrub_log_text(text)

    def test_a_single_rule_other_than_userinfo_still_converges_in_one_call(self) -> None:
        # No blanket single-rule fast path: conninfo masks its glued quote
        # suffix in one round, but the lane stays on the bounded loop.
        text = "?pwd='a b'c&x=1"
        assert scrub_log_text(text, URI_QUERY) == "?pwd=***&x=1"
        assert scrub_log_text(text, URI_QUERY) == reference_scrub_log_text(
            text, URI_QUERY
        )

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

    def test_the_oracle_fails_closed_when_its_round_budget_is_exhausted(
        self, monkeypatch
    ) -> None:
        # The two-changing-round corner above still needs another round
        # after a two-round budget, so the oracle must not return its partial
        # value or silently iterate beyond the cap.
        monkeypatch.setattr(reference, "MAX_SCRUB_ROUNDS", 2)
        assert reference_scrub_log_text("x://u:p&pwd='a'/b&x@h") == "***"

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
        boundary = reference._post_port_log_boundary(template, 4, 5, None)
        if not payload:
            assert scrub_log_text(template, URI_USER) == template  # empty password
        elif boundary is not None and boundary < len(template) - 2:
            assert scrub_log_text(template, URI_USER) == template
        else:
            assert scrub_log_text(template, URI_USER) == "a://u:***@h"
        assert reference_scrub_log_text(template, URI_USER) == scrub_log_text(
            template, URI_USER
        )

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
        # pinned literally in TestLibpqConninfoCreds and differentially
        # everywhere).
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
                assert reference_scrub_log_text(text, [lane]) == out
                assert reference.reference_scrub_log_text_once(out, [lane]) == out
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
        assert reference_scrub_log_text(text, rules) == out
        assert reference.reference_scrub_log_text_once(out, rules) == out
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
    assert reference_scrub_log_text(text, [lane]) == expected
    assert reference.reference_scrub_log_text_once(out, [lane]) == out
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
    assert reference_scrub_log_text(text, AUTH_EXTENDED) == expected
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
    assert reference_scrub_log_text(text, [lane]) == out
    assert reference.reference_scrub_log_text_once(out, [lane]) == out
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
    assert reference_scrub_log_text(nested_text, [lane]) == nested_out
    assert reference.reference_scrub_log_text_once(nested_out, [lane]) == nested_out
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
    assert reference_scrub_log_text(text, [lane]) == expected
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
    assert reference_scrub_log_text(text, [lane]) == out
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
    assert reference_scrub_log_text(text, [lane]) == expected
    assert reference.reference_scrub_log_text_once(out, [lane]) == out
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
    assert reference_scrub_log_text(text, API_KEY) == expected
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
    assert reference_scrub_log_text(text, [lane]) == expected
    assert reference.reference_scrub_log_text_once(out, [lane]) == out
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
    assert reference_scrub_log_text(text, [lane]) == expected
    assert reference.reference_scrub_log_text_once(out, [lane]) == out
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
    assert reference_scrub_log_text(text, [lane]) == expected
    assert reference.reference_scrub_log_text_once(out, [lane]) == out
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
    assert reference_scrub_log_text(text, rules) == out
    assert reference.reference_scrub_log_text_once(out, rules) == out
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
        assert reference_scrub_log_text(text, rules) == expected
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
    assert reference_scrub_log_text(text, API_KEY) == out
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
            assert reference_scrub_log_text(text, [lane]) == out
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
    assert reference_scrub_log_text(text, [lane_name]) == out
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
        assert reference_scrub_log_text(text, rules) == out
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
            assert reference_scrub_log_text(text, AUTH) == out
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
    assert reference_scrub_log_text(strict_text, AUTH_STRICT) == strict_expected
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
    assert reference_scrub_log_text(text, AUTH_EXTENDED) == out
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
    assert reference_scrub_log_text(text, COOKIE) == out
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
        assert reference_scrub_log_text(depth1_text, AUTH_EXTENDED) == depth1_out
        assert redactor.scrub(depth1_text) == depth1_out
        assert scrub_log_text(depth1_out, AUTH_EXTENDED) == depth1_out

        depth2_text = json.dumps(json.dumps(json.dumps(obj)))
        depth2_expected = json.dumps(json.dumps(json.dumps(expected_obj)))
        depth2_out = scrub_log_text(depth2_text, AUTH_EXTENDED)
        assert depth2_out == depth2_expected
        assert "SECRETMARK42" not in depth2_out
        assert json.loads(json.loads(json.loads(depth2_out))) == expected_obj
        assert reference_scrub_log_text(depth2_text, AUTH_EXTENDED) == depth2_out
        assert redactor.scrub(depth2_text) == depth2_out
        assert scrub_log_text(depth2_out, AUTH_EXTENDED) == depth2_out

        scalar_text = 'Authorization: Bearer \\\\\\"unclosed SECRETMARK42'
        scalar_expected = "Authorization: Bearer ***"
        scalar_out = scrub_log_text(scalar_text, AUTH_EXTENDED)
        assert scalar_out == scalar_expected
        assert "SECRETMARK42" not in scalar_out
        assert reference_scrub_log_text(scalar_text, AUTH_EXTENDED) == scalar_out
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
            assert reference_scrub_log_text(prefixed_text, AUTH_EXTENDED) == prefixed_out
            assert redactor.scrub(prefixed_text) == prefixed_out
            assert redactor.find_spans(prefixed_out) == []
            assert scrub_log_text(prefixed_out, AUTH_EXTENDED) == prefixed_out

        clean_closer_text = f"Authorization: Bearer abc\\{quote} safe"
        clean_closer_expected = f"Authorization: Bearer ***\\{quote} safe"
        clean_closer_out = scrub_log_text(clean_closer_text, AUTH_EXTENDED)
        assert clean_closer_out == clean_closer_expected
        assert reference_scrub_log_text(clean_closer_text, AUTH_EXTENDED) == clean_closer_out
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
            assert reference_scrub_log_text(prose_text, AUTH_EXTENDED) == prose_out
            assert redactor.scrub(prose_text) == prose_out
            assert scrub_log_text(prose_out, AUTH_EXTENDED) == prose_out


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
            assert reference_scrub_log_text(text, rules) == out, rules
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
            assert reference.reference_scrub_log_text_once(out, rules) == out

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
                    assert reference_scrub_log_text(text, rules) == out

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
            assert reference_scrub_log_text(text, rules) == out, (text, rules)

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
                assert reference_scrub_log_text(text, rules) == out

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
                assert reference_scrub_log_text(text, rules) == out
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

"""Behavioral differentials for ``tors.scrub_log_text``.

The oracle is this repo's own pure-Python reference
(``tests/reference.py::reference_scrub_log_text``): the regex-backed rules
(paired with ``_auth_bearer_mask``'s strict subsumption, legacy complement,
and active-owner anchor guards) and the hand-rolled pure-Python reference
scanners
(``_cookie_headers_mask`` for ``cookie_headers`` and ``_secret_tokens_mask``
for ``secret_tokens`` / ``pem_key_truncated``) live there as the single
reference source, and the extension is pinned against them directly. Two
layers are pinned here
and must not be conflated: the per-ROUND grammar (the chain's canonical pass
order and each rule's exact spans, exercised as each rule's ``log:<rule>``
builtin one shot against ``reference_scrub_log_text_once``, so a drift a
later round would normalise still fails) and the PUBLIC call, which runs
those rounds to a bounded value fixed point — ``reference_scrub_log_text``
repeats ``reference_scrub_log_text_once`` until the value stops changing (cap
32, falling back to ``***``), and the live call does the same internally — so
a cross-rule interaction that arms a later round's anchor is part of the
public contract, not something the caller reapplies. The chain order of one
round is
the canonical pass order ``tors.scrub_log_text`` applies regardless of the
caller's rule order: the userinfo mask (password mode, fused password plus
passwordless when ``uri_userinfo`` and ``uri_userinfo_passwordless`` are both
selected, or widest-mode-wins when ``uri_userinfo_full`` is selected; all
carry the fail-closed escaped-DETAIL boundary), then DETAIL lines (real
newlines, ExceptionGroup gutters included) and DETAIL runs (repr-flattened
``\\n`` separators, fail-closed at end of line), then
the protocol rules: ``auth_headers`` (header and scheme preserved, value
masked; the header-name frame also admits ``Proxy-Authorization`` and
``Authorization`` behind ``=`` and the flattened dump's
``proxy_authorization`` behind either delimiter, and a ``=``-delimited value
stops at ``&``), ``cookie_headers`` (hand-rolled reference scanner in
``tests/reference.py::_cookie_headers_mask``, preserving header frames and
enclosing single-line JSON/repr records while masking cookie values whole),
``api_key_headers``, ``oauth_tokens``, ``jwt_tokens``, ``presigned_url_sigs``, then
the credential-parameter mask (URI-query and libpq keyword anchors,
ASCII case-insensitive names, ``[ \\t]*`` around the ``=``, single-quoted
(``\\'``/``''``) / double-quoted / unquoted values), each a whole pass over
the current text. ``auth_headers`` runs BEFORE ``cookie_headers`` and
``jwt_tokens`` so ``Authorization: Bearer eyJ...`` keeps its frame and masks
whole, and its bare arm pairs the quoted pattern with value guards: a
standalone ``Bearer``/``Token``/``Basic`` masks only when the value clears 16
UTF-8 bytes and carries an ASCII digit, the guard
``reference_scrub_log_text_once`` applies in ``_bare_scheme_value`` (the same
pairing discipline ``secret_tokens`` below carries). The opt-in
``bare_bearer``, ``bare_bearer_strict``, ``auth_headers_extended``, and
``auth_headers_strict`` lanes combine with
``auth_headers`` in that same pass: ``auth_headers_strict`` subsumes
``auth_headers_extended`` and pairs with ``auth_headers`` through a monotonic
strict-owned frame complement, while ``bare_bearer`` and ``bare_bearer_strict``
remain independent overlap-union lanes (``bare_bearer`` matching a
token-shaped ``Bearer <token>`` run:
RFC 6750 §2.1 ``b64token``, a right boundary of end of text, Python
whitespace, a structural closer, a punctuation delimiter (``! ? # & |``), a
literal escaped whitespace spelling, or a direct ``:`` that closes the phrase
outside a reserved ``key:`` anchor, the four assignment-anchor/quote-frame
guards that keep a key or header frame intact, and the strong ``len >= 6`` or
uppercase-``B`` hyphenated ``len >= 8`` shape guard; ``bare_bearer_strict`` the
same run with a ``len >= 6`` plus one alphanumeric predicate;
``auth_headers_extended`` matching ``Authorization`` and
``Proxy-Authorization`` under the known ``AUTH_HEADER_SCHEMES`` table and
structural
``#auth-param`` / opaque-token value grammar across all four frames, with the
non-strict unknown-scheme arm preserving eligible schemes, including
RFC 9110 ``tchar`` punctuation, and failing ambiguous opaque-shaped candidates
closed across the whole value;
``auth_headers_strict`` the same headers and frames with only the scheme table
as an exemption, a known scheme resolving one RFC 9110 credential so trailing
log prose survives, and a value no scheme vouches for failing closed to
``***``); ``auth_headers_strict`` completely subsumes
``auth_headers_extended`` and pairs with ``auth_headers`` as a legacy
complement outside strict-owned header frames, while the selected lanes'
overlapping value spans are unioned before splicing; non-strict auth scanners
preserve the anchors owned by selected companion lanes and every valid PEM
private-key header, so a framed header value never hides a following
bare-Bearer credential; the conninfo pass is ONE pass
under FOUR names (``uri_query_creds`` selects the ``[?&]`` anchor grammar over
the six shared credential names, ``uri_query_creds_extended`` the SAME anchor
over the extended ops-standard key set (``sig``, ``api_key``, ``sas_token``,
...; the shared six included, the superset lane), ``uri_query_creds_bare``
widens that extended query anchor to byte 0, and ``libpq_conninfo_creds``
selects the libpq keyword lookbehind over the shared six; any combination,
``rules=None`` included, runs the combined pattern, never sequential
substitutions). The last rule, ``secret_tokens``, is not one of the
consumer's compiled regexes: it is the secret-token redaction grammars
(``src/secret_impl.rs``'s cited vendor shapes — AWS access keys, Slack
tokens, Stripe keys, GitHub's prefixed tokens and PATs, PEM private-key
blocks, Airtable, SendGrid, Standard Webhooks/Stripe, Hugging Face, Groq,
npm, PyPI — the high-precision ``SECRET_RULES_DEFAULT`` set, so bare
git SHAs never match), appended LAST so the established chain's contract is
untouched, each span spliced to ``***``; ``pem_key_truncated`` is the
opt-in lane that joins that one unified scan. The oracle side is the
hand-rolled pure-Python transcription in
``tests/reference.py`` (``_secret_tokens_mask``), and the grammar's own
vectors live in ``tests/test_secret_grammars.py``.
A change to any rule grammar or to the order is a deliberate grammar change
in ``tests/reference.py`` and the Rust scanners together, visibly, never as a
silent tors behavior change.

Two deliberate behavior changes are part of this grammar
security-policy calls documented where the old contract was stated
(src/scrub_impl.rs's header, docs/api.md): the escaped-DETAIL lookahead's
final bare ``$`` leg is FAIL-CLOSED — an unterminated repr scrubs through
end of line, inverting 0.7.0's pinned "unterminated run is left alone" —
and the conninfo value class no longer stops at ``@`` (a password may
legally carry one; 0.7.0 left the tail riding after the ``***``).

Two grammar additions compose with ``scrub_secrets``. An already-masked
conninfo value keeps only the canonical punctuation after it (a ``,``/``;``,
or a repr's ``)``/``]``/``}`` closers with an optional trailing ``,``/``;``), so
re-scrubbing a mask never eats it. And a value that is
exactly one ``scrub_secrets`` correlation token (``<head>~<12 lowercase
hex>``) is preserved verbatim by every value-masking lane, because that value
is already the redacted form; a value holding a token AND other material
(userinfo with a username, a multi-pair cookie) is never exempt. Both sides
implement the one rule: the Python side filters the lane span lists
(``_except_correlation_tokens``) and gives the presigned lane a
replacement function (``_mask_presigned_value``) because a substitution
cannot leave a value unwritten.

Why the failure mode needs this file: silent under-redaction. A port bug
that leaves a row value or a password in the output crashes nothing and
fails no structural check; only equality against the exact chain the
consumer runs can catch it, so that equality is asserted over per-PR lanes
(hand corpus, generated grids, needle-chain + userinfo-fail-chain parity
shapes, the suite's scrub corpus at three sizes, seed-free hypothesis lanes
over four alphabets) and nightly lanes (the exhaustive short-string sweeps
over the param-rule alphabet — 67,200 cells — the conninfo quoted-value
grammar — 635 cells — and the OAuth escape value class — 29,524 cells — the
``sweep`` lane, json_repair's precedent — and the ``timing`` thread-CPU
ceiling and growth-ratio cells). Lane counts are reported per lane, never as one combined headline
presented as the per-PR gate: per-PR is the default selection
(``-m "not timing and not sweep"``); sweep + timing run once on the 3.12 leg.
"""

from __future__ import annotations

import ast
import collections.abc
import functools
import itertools
import json
import pathlib
import random
import re
import subprocess
import sys

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st
from scrub_container_helpers import assert_serializer_sibling as _assert_serializer_sibling
from scrub_container_helpers import serialize_container as _serialize_container

import reference
import tors
from loop_harness import first_clean_ratio, min_thread_cpu_ms, min_thread_cpu_pair_ms
from reference import (
    _CRED_PARAM_NAMES,
    _CRED_PARAM_NAMES_EXTENDED,
    AUTH_HEADER_SCHEMES,
    LOG_RULES_ALL,
    LOG_RULES_DEFAULT,
    SCRUB_RULES,
    _correlation_token_end,
    reference_scrub_log_text,
    reference_scrub_log_text_once,
    scrub_corpus,
)

# The rule lanes every corpus case runs under: the full chain, each rule
# alone, and the interaction pairs (pg+userinfo, the pair whose interaction
# is the canonical-order contract — `uri_userinfo` runs before
# `pg_detail_lines` with a fail-closed escaped-DETAIL boundary so neither a
# password nor a DETAIL payload survives when both appear on one line; the two
# conninfo names together, the pair that must run as ONE combined pass; and
# auth+jwt, the pair whose order keeps `Authorization: Bearer ***` whole).
RULE_LANES: list[tuple[str, list[str] | None]] = [
    ("full", None),
    ("uri_userinfo", ["uri_userinfo"]),
    ("pg_detail_lines", ["pg_detail_lines"]),
    ("auth_headers", ["auth_headers"]),
    ("cookie_headers", ["cookie_headers"]),
    ("oauth_tokens", ["oauth_tokens"]),
    ("jwt_tokens", ["jwt_tokens"]),
    ("presigned_url_sigs", ["presigned_url_sigs"]),
    ("uri_query_creds", ["uri_query_creds"]),
    ("uri_query_creds_extended", ["uri_query_creds_extended"]),
    ("libpq_conninfo_creds", ["libpq_conninfo_creds"]),
    ("conninfo-both", ["uri_query_creds", "libpq_conninfo_creds"]),
    ("conninfo-extended", ["uri_query_creds_extended", "libpq_conninfo_creds"]),
    ("conninfo-all-three", [
        "uri_query_creds",
        "uri_query_creds_extended",
        "libpq_conninfo_creds",
    ]),
    ("conninfo-bare+lookbehind", ["uri_query_creds_bare", "libpq_conninfo_creds"]),
    ("pg+userinfo", ["pg_detail_lines", "uri_userinfo"]),
    ("auth+jwt", ["auth_headers", "jwt_tokens"]),
    ("auth+cookie", ["auth_headers", "cookie_headers"]),
    # Combined auth-header + bare-Bearer pass: independent scans with overlap union.
    ("auth+bare_bearer", ["auth_headers", "bare_bearer"]),
    (
        "auth-all-lanes",
        [
            "auth_headers",
            "bare_bearer",
            "bare_bearer_strict",
            "auth_headers_extended",
            "auth_headers_strict",
        ],
    ),
    ("secret_tokens", ["secret_tokens"]),
    ("pem_key_truncated", ["pem_key_truncated"]),
    ("secret+truncated", ["secret_tokens", "pem_key_truncated"]),
    ("uri_userinfo_full", ["uri_userinfo_full"]),
    ("userinfo+userinfo_full", ["uri_userinfo", "uri_userinfo_full"]),
    ("pg+userinfo_full", ["pg_detail_lines", "uri_userinfo_full"]),
    (
        "userinfo+passwordless",
        ["uri_userinfo", "uri_userinfo_passwordless"],
    ),
    ("bare_bearer", ["bare_bearer"]),
    ("uri_query_creds_bare", ["uri_query_creds_bare"]),
    ("auth_headers_extended", ["auth_headers_extended"]),
    ("uri_userinfo_passwordless", ["uri_userinfo_passwordless"]),
    ("auth_headers_strict", ["auth_headers_strict"]),
    ("bare_bearer_strict", ["bare_bearer_strict"]),
    ("api_key_headers", ["api_key_headers"]),
    # `api_key_headers` runs after `cookie_headers` and before `oauth_tokens`
    # in its own pass, so a cookie value masks whole and an OAuth parameter
    # keeps its anchor.
    ("cookie+api_key", ["cookie_headers", "api_key_headers"]),
    ("api_key+oauth", ["api_key_headers", "oauth_tokens"]),
    # Each strict lane against the lane it widens, so a drift in either is a
    # parity failure, not a silent re-mask.
    ("auth_strict+extended", ["auth_headers_strict", "auth_headers_extended"]),
    ("bare_strict+bare", ["bare_bearer_strict", "bare_bearer"]),
    # The published `tors.LOG_RULES_ALL` preset (every name, the nine opt-in
    # lanes included): the selection that ships as `"all"` in both bindings.
    ("all-preset", list(tors.LOG_RULES_ALL)),
]

#: The single-rule selections, DERIVED from the lane table above so a lane
#: added there is per-round-pinned everywhere without a second list; the
#: completeness pin below keeps the derivation honest against `SCRUB_RULES`.
_SINGLE_RULE_LANES: tuple[str, ...] = tuple(
    rules[0] for _, rules in RULE_LANES if rules is not None and len(rules) == 1
)


@functools.cache
def _one_round(rule: str) -> tors.CompiledRedactor:
    """One rule's one-SHOT redactor: its ``log:<rule>`` builtin, spliced the
    way the chain splices (every span to ``***``, except the DETAIL lane,
    whose lines are deleted). The public call repeats this layer, so racing
    it against ``reference_scrub_log_text_once`` pins the per-round grammar
    even where a later round would normalise a drift back to the same final
    value.
    """
    replace = tors.Replace.drop() if rule == "pg_detail_lines" else tors.Replace.literal("***")
    return tors.CompiledRedactor([tors.Rule.builtin("one_round", f"log:{rule}", replace=replace)])


@functools.cache
def _compiled_for_rules(rules: tuple[str, ...] | None) -> tors.CompiledRedactor:
    if rules is None:
        return tors.CompiledRedactor([tors.Rule.builtin("default", "log:default")])
    return tors.CompiledRedactor(
        [tors.Rule.builtin(name, f"log:{name}") for name in rules]
    )


def _span_intervals(text: str, rules: tuple[str, ...] | None) -> list[tuple[int, int]]:
    return [
        (span["start"], span["end"])
        for span in _compiled_for_rules(rules).find_spans(text)
    ]


def _assert_changed_auth_lane_pin(
    text: str,
    rules: tuple[str, ...] | None,
    want: str,
    spans: list[tuple[int, int]],
    canaries: tuple[str, ...],
) -> None:
    got = tors.scrub_log_text(text, rules)
    assert got == want, (rules, text, got)
    assert _span_intervals(text, rules) == spans, (rules, text)
    for canary in canaries:
        assert canary not in got, (rules, text, canary, got)


def _mask_cover_is_monotonic(
    text: str,
    lower: tuple[str, ...] | None,
    upper: tuple[str, ...] | None,
) -> bool:
    upper_spans = _span_intervals(text, upper)
    return all(
        any(upper_start <= start and end <= upper_end for upper_start, upper_end in upper_spans)
        for start, end in _span_intervals(text, lower)
    )


_KNOWN_AUTH_SCHEMES_LOWER = frozenset(name.lower() for name in AUTH_HEADER_SCHEMES)
_AUTH_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789!#$%*+-.^_`|~")


def _normalized_rules(
    rules: str | collections.abc.Sequence[str] | None,
) -> tuple[str, ...]:
    if rules is None or rules == "default":
        return LOG_RULES_DEFAULT
    if rules == "all":
        return LOG_RULES_ALL
    if isinstance(rules, str):
        return (rules,)
    return tuple(rules)


def _preserved_prefix_boundary(text: str, pos: int) -> bool:
    if pos >= len(text):
        return True
    ch = text[pos]
    return ch.isspace() or ch in "&,;)]}>\"'"


def _unknown_scheme_hspace_end(text: str, start: int) -> tuple[int, bool]:
    i = start
    while i < len(text):
        if text[i] in " \t":
            i += 1
            continue
        if text[i] == "\\":
            run_end = i
            while run_end < len(text) and text[run_end] == "\\":
                run_end += 1
            if (
                (run_end - i) % 2 == 1
                and run_end < len(text)
                and text[run_end] == "t"
            ):
                i = run_end + 1
                continue
        break
    return i, i > start


def _unknown_scheme_word_end(text: str, start: int) -> int:
    if start >= len(text) or not (text[start].isascii() and text[start].isalpha()):
        return start
    end = start + 1
    while end < len(text):
        ch = text[end]
        if not ch.isascii() or ch.lower() not in _AUTH_SCHEME_CHARS:
            break
        end += 1
    return end


def _is_opaque_auth_credential_shape(token: str) -> bool:
    if not any(ch.isascii() and ch.isalpha() for ch in token):
        return False
    if any(ch.isascii() and ch.isdigit() for ch in token):
        return True
    if any(ch in "_.+/=~" for ch in token):
        return True
    tail = token[1:]
    uppercase = sum(ch.isascii() and ch.isupper() for ch in tail)
    lowercase = sum(ch.isascii() and ch.islower() for ch in tail)
    if uppercase >= 2 and lowercase >= 2:
        return True
    return any(
        token[index].isascii()
        and token[index].isalnum()
        and token[index + 1] == "-"
        and token[index + 2].isascii()
        and token[index + 2].isalnum()
        for index in range(len(token) - 2)
    )


def _unknown_scheme_quote_open(text: str, start: int) -> bool:
    return re.match(r"\\{0,2}[\"']", text[start:]) is not None


def _unknown_scheme_auth_param_start(text: str, start: int) -> bool:
    if start >= len(text) or not (text[start].isascii() and text[start].isalnum()):
        return False
    i = start + 1
    while (
        i < len(text)
        and text[i].isascii()
        and (text[i].isalnum() or text[i] in "_.-")
    ):
        i += 1
    i, _ = _unknown_scheme_hspace_end(text, i)
    if i >= len(text) or text[i] != "=":
        return False
    i, _ = _unknown_scheme_hspace_end(text, i + 1)
    if i >= len(text):
        return False
    if _unknown_scheme_quote_open(text, i):
        return True
    return text[i] not in " \t\r\n,;=)]}>\\"


def _unknown_scheme_comma_list_proof(
    text: str, start: int, *, stop_at_amp: bool = False
) -> bool:
    i = start
    while i < len(text):
        ch = text[i]
        if ch in ",\r\n;" or ch in " \t" or (stop_at_amp and ch == "&"):
            break
        if ch == "\\" and _unknown_scheme_hspace_end(text, i)[1]:
            break
        i += 1
    if i == start:
        return False
    i, _ = _unknown_scheme_hspace_end(text, i)
    if i >= len(text) or text[i] != ",":
        return False
    i, _ = _unknown_scheme_hspace_end(text, i + 1)
    return i < len(text) and text[i] not in "\r\n,"


def _unknown_scheme_single_token_proof(
    text: str, start: int, *, stop_at_amp: bool = False
) -> bool:
    i = start
    while i < len(text):
        ch = text[i]
        if ch in "\r\n,;" or ch in " \t" or (stop_at_amp and ch == "&"):
            break
        if ch == "\\" and _unknown_scheme_hspace_end(text, i)[1]:
            break
        i += 1
    token = text[start:i]
    return bool(token) and (
        token.startswith("***")
        or _is_opaque_auth_credential_shape(token)
        or len(token.encode("utf-8")) >= 16
        or token.endswith("=")
    )


def _unknown_scheme_credential_proof(
    text: str,
    start: int,
    *,
    allow_nested_known: bool,
    stop_at_amp: bool = False,
) -> bool:
    if start >= len(text) or text[start] in "\r\n":
        return False
    if stop_at_amp and text[start] == "&":
        return False
    if text.startswith("-----BEGIN", start):
        return False
    if _unknown_scheme_quote_open(text, start):
        return True
    if allow_nested_known:
        for scheme in AUTH_HEADER_SCHEMES:
            end = start + len(scheme)
            if text[start:end].lower() != scheme.lower():
                continue
            credential_start, had_hspace = _unknown_scheme_hspace_end(text, end)
            if (
                had_hspace
                and credential_start < len(text)
                and text[credential_start] not in "\r\n"
                and _unknown_scheme_credential_proof(
                    text,
                    credential_start,
                    allow_nested_known=False,
                    stop_at_amp=stop_at_amp,
                )
            ):
                return True
            break
    if _unknown_scheme_auth_param_start(text, start):
        return True
    if _unknown_scheme_comma_list_proof(text, start, stop_at_amp=stop_at_amp):
        return True
    return _unknown_scheme_single_token_proof(text, start, stop_at_amp=stop_at_amp)


def _classifier_canonical_frame(
    text: str, pos: int
) -> tuple[int, int, str, bool, int] | None:
    """Parse a canonical header-lane frame at `pos`: `(name_start,
    delimiter_pos, delimiter, key_had_closing_quote, raw_value_start)`."""
    if not reference._header_left_boundary_ok(text, pos):
        return None
    name_end = None
    for name in reference._AUTH_HEADER_NAMES:
        candidate_end = pos + len(name)
        if (
            candidate_end <= len(text)
            and reference._ascii_lower(text[pos:candidate_end]) == name
        ):
            name_end = candidate_end
            break
    if name_end is None:
        return None
    key_had_closing_quote = False
    after = name_end
    quote_frame = reference._quote_frame_at(text, name_end)
    if quote_frame is not None:
        key_had_closing_quote = True
        after = name_end + quote_frame[1]
    delimiter_pos = reference._skip_hspace(text, after)
    if delimiter_pos >= len(text) or text[delimiter_pos] not in ":=":
        return None
    delimiter = text[delimiter_pos]
    raw_value_start = (
        reference._skip_uri_query_leading_space(text, delimiter_pos + 1)
        if delimiter == "="
        and not key_had_closing_quote
        and pos > 0
        and text[pos - 1] in "?&"
        else reference._skip_hspace(text, delimiter_pos + 1)
    )
    return pos, delimiter_pos, delimiter, key_had_closing_quote, raw_value_start


def _classifier_legacy_effective_name_start(text: str, matched: int) -> int:
    start = matched
    while start > 0:
        ch = text[start - 1]
        if not (reference._is_ascii_alnum(ch) or ch in "_.-"):
            break
        if ch in "nrt" and reference._has_odd_preceding_backslashes_since(
            text, start - 1
        ):
            break
        start -= 1
    return start


def _classifier_legacy_frame(
    text: str, pos: int
) -> tuple[int, int, str, bool, int] | None:
    """Parse a legacy header frame at `pos` with the reference parser."""
    parsed = reference._legacy_auth_header_frame(text, pos, True)
    if parsed is None:
        return None
    delimiter, raw_value_start, _frame_start = parsed
    delimiter_pos = text.find(delimiter, pos)
    if delimiter_pos < 0 or delimiter_pos > raw_value_start:
        return None
    trimmed = delimiter_pos
    while trimmed > pos and text[trimmed - 1] in " \t":
        trimmed -= 1
    key_had_closing_quote = (
        reference._quote_frame_before(text, trimmed, pos) is not None
    )
    return (
        pos,
        delimiter_pos,
        delimiter,
        key_had_closing_quote,
        raw_value_start,
    )


def _classifier_frame_value_end(
    text: str,
    value_start: int,
    frame: tuple[str, str],
    query_field: bool,
    memo: reference._AnchorScanMemo,
) -> int:
    kind, quote = frame
    if kind == "bare":
        return len(text)
    outcome, pos = reference._scan_auth_quote_closer(
        text,
        value_start,
        kind,
        quote,
        query_field,
        memo.quote_closer,
    )
    if kind in ("quoted", "wrapper_quoted"):
        return pos
    if outcome in ("closed", "unclosed"):
        return pos
    line_end = len(text)
    for break_char in ("\r", "\n"):
        index = text.find(break_char, pos)
        if index != -1:
            line_end = min(line_end, index)
    return line_end


def _classifier_anchors(selected: tuple[str, ...]) -> reference._PreservedAnchors:
    return reference._PreservedAnchors(
        cookie="cookie_headers" in selected,
        oauth="oauth_tokens" in selected,
        api_key="api_key_headers" in selected,
        auth_strict="auth_headers_strict" in selected,
        auth_extended="auth_headers_extended" in selected,
        auth_legacy="auth_headers" in selected,
    )


def _classifier_quoted_credential_start_changes(
    text: str,
    abs_value_start: int,
    raw_value_start: int,
    frame_start: int,
    frame: tuple[str, str],
    credential_start: int,
    bare_kind: str,
    anchors: reference._PreservedAnchors,
    memo: reference._AnchorScanMemo,
    enclosing_wrapper: reference._QuoteFrame | None,
) -> bool:
    """Whether a quoted frame closing at the unknown scheme's credential
    start is reinterpreted by the production quote scan plus wrapper clamp."""
    kind, quote = frame
    outcome, pos = reference._scan_auth_quote_closer(
        text,
        credential_start,
        kind,
        quote,
        reference._bare_query_field(bare_kind),
        memo.quote_closer,
    )
    if kind in ("quoted", "wrapper_quoted") or outcome in ("closed", "unclosed"):
        frame_end = pos
    else:
        frame_end = len(text)
        for break_char in ("\r", "\n"):
            index = text.find(break_char, pos)
            if index != -1:
                frame_end = min(frame_end, index)
    open_len = {
        "quoted": 1,
        "escaped_quoted": 2,
        "double_escaped_quoted": 3,
    }.get(kind)
    frame_body_start = abs_value_start
    if open_len is not None:
        candidate = raw_value_start + open_len
        if (
            reference._value_derived_frame_open_len(text, candidate, kind, quote)
            is not None
        ):
            frame_body_start = candidate
    frame_end = reference._clamp_enclosing_wrapper_end(
        text,
        frame_body_start,
        frame_start,
        frame,
        frame_end,
        bare_kind,
        anchors,
        memo,
        enclosing_wrapper,
    )
    if credential_start >= frame_end:
        return False
    credential = text[credential_start:frame_end]
    return credential != "***" and _unknown_scheme_credential_proof(
        credential,
        0,
        allow_nested_known=True,
        stop_at_amp=False,
    )


def _has_new_non_strict_auth_behavior(
    text: str,
    rules: str | collections.abc.Sequence[str] | None = None,
) -> bool:
    """Whether `text` can reach the non-strict unknown-scheme arm in `rules`.

    Frames come from the reference frame parser, and ownership mirrors the
    production lane boundaries: the legacy word boundary, the canonical
    header-name boundary, hyphenated ownership by the legacy lane only, and
    strict-owned canonical exclusion when the strict lane is selected.
    """
    selected = _normalized_rules(rules)
    legacy_lane = "auth_headers" in selected
    extended_lane = "auth_headers_extended" in selected
    strict_lane = "auth_headers_strict" in selected
    anchors = _classifier_anchors(selected)
    seen_delimiters: set[int] = set()
    for pos in range(len(text)):
        canonical = _classifier_canonical_frame(text, pos)
        legacy = (
            None
            if canonical is not None
            else _classifier_legacy_frame(text, pos)
        )
        if canonical is None and legacy is None:
            continue
        if canonical is not None:
            name_start, delimiter_pos, delimiter, key_quoted, _raw = canonical
            canonical_owned = True
            legacy_owned = True
        else:
            assert legacy is not None
            matched_start, delimiter_pos, delimiter, key_quoted, _raw = legacy
            name_start = _classifier_legacy_effective_name_start(
                text, matched_start
            )
            canonical_owned = False
            legacy_owned = True
        if delimiter_pos in seen_delimiters:
            continue
        seen_delimiters.add(delimiter_pos)
        if strict_lane and canonical_owned:
            continue
        if not (
            (legacy_lane and legacy_owned)
            or (extended_lane and canonical_owned)
        ):
            continue
        memo = reference._AnchorScanMemo()
        (
            frame,
            value_start,
            raw_value_start,
            _key_q,
            empty_wrapper_closer,
            enclosing_wrapper,
        ) = reference._auth_value_frame_at(
            text,
            name_start,
            delimiter_pos,
            key_quoted,
            memo,
        )
        bare_kind = reference._bare_frame_kind_at(
            text, name_start, delimiter_pos, key_quoted
        )
        if empty_wrapper_closer:
            outcome, resolved_frame, resolved_start, _wrapper = (
                reference._adjacent_wrapper_ownership(
                    text,
                    value_start,
                    frame,
                    name_start,
                    reference._bare_query_field(bare_kind),
                    anchors,
                    memo,
                )
            )
            if outcome == "clean_empty":
                continue
            frame, value_start = resolved_frame, resolved_start
        query_field = reference._bare_query_field(bare_kind)
        value_end = _classifier_frame_value_end(
            text, value_start, frame, query_field, memo
        )
        if value_end < value_start:
            continue
        abs_value_start = value_start
        value = text[value_start:value_end]
        stop_at_amp = delimiter == "=" and frame[0] == "bare"
        value_start = 0
        preserved_prefix = False
        while value_start < len(value):
            if value.startswith(
                "***", value_start
            ) and _preserved_prefix_boundary(value, value_start + 3):
                value_start += 3
                preserved_prefix = True
            else:
                token_end = _correlation_token_end(value, value_start)
                if token_end is None or not _preserved_prefix_boundary(
                    value, token_end
                ):
                    break
                value_start = token_end
                preserved_prefix = True
            value_start, had_hspace = _unknown_scheme_hspace_end(
                value, value_start
            )
            if not had_hspace:
                break
        if value_start >= len(value):
            continue
        scheme_end = _unknown_scheme_word_end(value, value_start)
        if scheme_end == value_start:
            continue
        credential_start, had_hspace = _unknown_scheme_hspace_end(
            value, scheme_end
        )
        if not had_hspace:
            continue
        scheme = value[value_start:scheme_end].lower()
        if scheme in _KNOWN_AUTH_SCHEMES_LOWER and not preserved_prefix:
            legacy_scheme_owns = scheme in ("bearer", "token", "basic") and value[
                scheme_end
            ] in " \t"
            if legacy_scheme_owns or not legacy_lane:
                continue
        if credential_start >= len(value):
            if (
                credential_start == len(value)
                and frame[0]
                in (
                    "quoted",
                    "wrapper_quoted",
                    "escaped_quoted",
                    "double_escaped_quoted",
                )
                and _classifier_quoted_credential_start_changes(
                    text,
                    abs_value_start,
                    raw_value_start,
                    name_start,
                    frame,
                    abs_value_start + credential_start,
                    bare_kind,
                    anchors,
                    memo,
                    enclosing_wrapper,
                )
            ):
                return True
            continue
        if _unknown_scheme_credential_proof(
            value,
            credential_start,
            allow_nested_known=True,
            stop_at_amp=stop_at_amp,
        ):
            return True
    return False


def _public_chain_has_new_non_strict_auth_behavior(
    text: str,
    rules: str | collections.abc.Sequence[str] | None = None,
) -> bool:
    """Whether any round of the public fixed point reaches the new arm.

    A companion lane can mask a short first credential and thereby expose an
    already-redacted credential to the next round's unknown-scheme walk. The
    one-round classifier alone cannot exempt that intentional divergence.
    """
    current = text
    for _ in range(reference.MAX_SCRUB_ROUNDS):
        if _has_new_non_strict_auth_behavior(current, rules):
            return True
        next_text = reference_scrub_log_text_once(current, rules)
        if next_text == current:
            return False
        current = next_text
    return False


def _selection_has_changed_non_strict_auth_lane(
    rules: str | collections.abc.Sequence[str] | None,
) -> bool:
    selected = _normalized_rules(rules)
    return "auth_headers" in selected or (
        "auth_headers_extended" in selected and "auth_headers_strict" not in selected
    )


def _selection_enters_multi_round_changed_non_strict_auth_lane(
    rules: str | collections.abc.Sequence[str] | None,
) -> bool:
    """Whether a selection may take the multi-round changed non-strict
    auth-lane fallback exemption.

    Strict-inclusive selections (including ``LOG_RULES_ALL``) never do: strict
    subsumes the non-strict lane, so a mismatch there must stay an exact
    differential failure through the multi-round fallback."""
    selected = _normalized_rules(rules)
    return (
        "auth_headers_strict" not in selected
        and _selection_has_changed_non_strict_auth_lane(selected)
    )


_PREVIEW_LIMIT = 160  # chars of each value a failure message may quote


def _preview_text(text: str) -> str:
    """A bounded preview for a failure message: the corpus vectors reach
    1 MB, so an unbounded dump buries the rest of a CI log."""
    return text if len(text) <= _PREVIEW_LIMIT else text[: _PREVIEW_LIMIT - 3] + "..."


def _assert_one_round_parity(text: str, rules: list[str] | None) -> None:
    """Assert the live per-ROUND value when the selection is a single rule:
    that rule's own scanner, one shot, against the oracle's one round, and the
    same agreement on the round after it. Only single-rule selections have a
    public one-shot spelling (the multi-rule chain's intermediate value is the
    private Rust helper's, pinned there), so other selections are not this
    layer's to check. The second round is part of the check because a lane's
    own output can still move once (a mask can leave an anchor the next round
    resolves); without it, a per-round divergence could still reach the same
    public fixed point by luck.
    """
    if rules is None or len(rules) != 1:
        return
    lane = _one_round(rules[0])
    want = reference_scrub_log_text_once(text, rules)
    assert lane.scrub(text) == want, (
        f"rule={rules[0]} round=1 len={len(text)} text={_preview_text(text)!r}"
    )
    assert lane.scrub(want) == reference_scrub_log_text_once(want, rules), (
        f"rule={rules[0]} round=2 len={len(text)} text={_preview_text(text)!r} "
        f"round1={_preview_text(want)!r}"
    )


class TestReferenceInvariants:
    def test_the_extended_cred_param_names_are_a_longest_first_superset(self) -> None:
        # The combined-pattern selection relies on the extended key set being a
        # strict superset of the shared key set ordered longest first without
        # duplicate entries.
        assert _CRED_PARAM_NAMES
        assert len(set(_CRED_PARAM_NAMES)) == len(_CRED_PARAM_NAMES)
        assert len(set(_CRED_PARAM_NAMES_EXTENDED)) == len(_CRED_PARAM_NAMES_EXTENDED)
        assert set(_CRED_PARAM_NAMES) < set(_CRED_PARAM_NAMES_EXTENDED)
        lengths = [len(n) for n in _CRED_PARAM_NAMES_EXTENDED]
        assert lengths == sorted(lengths, reverse=True)

    def test_the_canonical_rule_name_order_is_pinned(self) -> None:
        # The published name order, independent of the caller's selection
        # order. Application order is separate: the userinfo pass
        # (widest-mode-wins) runs first even though its opt-in widest-mode name
        # is appended last.
        assert SCRUB_RULES == (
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

    def test_the_published_preset_is_the_reference_tuple(self) -> None:
        # Two spellings of the same published set: the binding's preset tuple
        # and the oracle's canonical name tuple. A rule added to one alone
        # would leave the differential corpus running a different chain than
        # `rules="all"` does.
        assert tuple(tors.LOG_RULES_ALL) == LOG_RULES_ALL
        assert tuple(tors.LOG_RULES_DEFAULT) == LOG_RULES_DEFAULT

    def test_the_published_scheme_table_mirrors_the_reference(self) -> None:
        # One known table, four spellings: the Rust const, the Python export,
        # the oracle's mirror, and the TypeScript constant. This pins the two
        # Python-side copies name for name and in scanner order; the TypeScript
        # copy is pinned against the compiled module by the package's own
        # suite.
        assert tuple(tors.AUTH_HEADER_SCHEMES) == AUTH_HEADER_SCHEMES
        assert len(set(AUTH_HEADER_SCHEMES)) == len(AUTH_HEADER_SCHEMES)
        lengths = [len(name) for name in AUTH_HEADER_SCHEMES]
        assert lengths == sorted(lengths, reverse=True), "longest first"

    def test_non_strict_auth_classifier_uses_table_eligibility_and_presets(
        self,
    ) -> None:
        assert _selection_has_changed_non_strict_auth_lane("all")
        assert _selection_has_changed_non_strict_auth_lane("default")
        assert not _has_new_non_strict_auth_behavior("authorization: failed")
        assert not _has_new_non_strict_auth_behavior(
            "Authorization: unable to authenticate"
        )
        assert not _has_new_non_strict_auth_behavior(
            "Authorization: Digest tok123", ("auth_headers_extended",)
        )
        assert _has_new_non_strict_auth_behavior(
            "Authorization: Digest tok123", ("auth_headers",)
        )
        assert _has_new_non_strict_auth_behavior(
            "Authorization: CustomScheme token=SECRETMARK42",
            ("auth_headers_extended",),
        )

    def test_every_rule_has_a_single_rule_differential_lane(self) -> None:
        # `_SINGLE_RULE_LANES` is derived from RULE_LANES, so a rule added to
        # the chain without a lane would silently lose its public AND
        # per-round differential; this fails until the lane table catches up.
        assert _SINGLE_RULE_LANES == SCRUB_RULES


# --- classification pins: the two CPython-re-vs-Rust-std seams ----------------------
#
# Lane split: the per-PR differential corpus above runs by default
# (`-m "not timing and not sweep"`); the 67,200-cell exhaustive sweep lane
# (`-m sweep`, 3.12 leg only) and the timing lane (`-m timing`, 3.12 leg
# only) are nightly/once-per-push, not per-PR. Headline cell counts must
# name their lane (e.g. "67k sweep (nightly)" vs "per-PR corpus"), never a
# combined total presented as the per-PR gate.
PINNED_RUSTC = "1.100"
PINNED_UNIDATA = "16.0.0"


class TestClassificationPins:
    def test_word_demote_toolchain_pins(self) -> None:
        """H1 tripwire: WORD_DEMOTE_RANGES was generated against rustc
        1.98.1 + UCD 16.0.0 (CPython 3.14). A toolchain/UCD jump that moves
        the recomputed ranges is a deliberate re-sync — rerun
        tools/enum.rs + tools/gen_word_demote_table.py and update the pins
        here, the script, and the table together — never a silent edit."""
        import unicodedata

        running = unicodedata.unidata_version

        def _version_tuple(v: str) -> tuple[int, ...]:
            return tuple(int(p) for p in v.split("."))

        if _version_tuple(running) < _version_tuple(PINNED_UNIDATA):
            pytest.skip(f"toolchain pin leg requires UCD {PINNED_UNIDATA}+; running {running}")

        assert unicodedata.unidata_version == PINNED_UNIDATA, (
            f"UCD drift: running {unicodedata.unidata_version} vs pinned "
            f"{PINNED_UNIDATA} — rerun tools/gen_word_demote_table.py; if the "
            "ranges moved, re-sync the table and the pins together"
        )
        try:
            out = subprocess.run(
                ["rustc", "--version"],
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            ).stdout.strip()
        except (OSError, subprocess.SubprocessError) as exc:
            # The pin leg guarantees rustc (the regen recipe needs it), so a
            # missing toolchain is a failure, not a skip: skipping would
            # silently waive the tripwire this test exists to enforce.
            pytest.fail(f"rustc not available on the pin leg: {exc}")
            return
        if PINNED_RUSTC not in out:
            # The rustc version pin is advisory: runner images update
            # rustc between runs (1.98.1 -> 1.99.0 red this leg with the
            # committed table still correct). The CONTRACT is the CONTENT:
            # regenerate with the running rustc and demand the identical
            # table; a moved range set is the re-sync signal, a match is
            # the tripwire passing.
            repo = pathlib.Path(__file__).resolve().parent.parent
            enum_bin = pathlib.Path("/tmp/tors_enum_word_demote")
            alnum_txt = pathlib.Path("/tmp/tors_rust_alnum.txt")
            build = subprocess.run(
                ["rustc", "-O", str(repo / "tools/enum.rs"), "-o", str(enum_bin)],
                capture_output=True,
                text=True,
                timeout=120,
            )
            assert build.returncode == 0, (
                f"enum.rs failed to build under {out!r}: {build.stderr[-400:]}"
            )
            with alnum_txt.open("w") as alnum_out:
                scan = subprocess.run(
                    [str(enum_bin)],
                    stdout=alnum_out,
                    capture_output=False,
                    text=True,
                    timeout=120,
                )
            assert scan.returncode == 0, "the enum scan failed"
            gen = subprocess.run(
                [
                    sys.executable,
                    str(repo / "tools/gen_word_demote_table.py"),
                    str(alnum_txt),
                ],
                capture_output=True,
                text=True,
                timeout=120,
            )
            assert gen.returncode == 0, (
                f"rustc {out!r} moved the demote set vs the committed table "
                f"(generated against {PINNED_RUSTC}): rerun tools/enum.rs + "
                "tools/gen_word_demote_table.py, re-sync the table and the "
                f"pins together. Generator said: {gen.stdout[-400:]}"
            )

    def test_space_table_exhaustive(self) -> None:
        """H2: pin the whole \\s seam, not just the spot checks — over every
        codepoint, CPython ``re`` ``\\s`` agrees with ``str.isspace`` (which
        is what the hypothesis ``_legal_credential_payload`` helper and the
        Rust ``is_python_space`` close over: White_Space + U+001C..U+001F).
        Any UCD change that moves this equivalence is a re-sync, not a
        silent pass."""
        pat = re.compile(r"\s")
        bad: list[int] = []
        for cp in range(0x110000):
            if 0xD800 <= cp <= 0xDFFF:
                continue
            ch = chr(cp)
            if (pat.match(ch) is not None) != ch.isspace():
                bad.append(cp)
                if len(bad) >= 8:
                    break
        assert not bad, (
            f"\\s vs isspace diverged at {[hex(c) for c in bad]} "
            f"(UCD {__import__('unicodedata').unidata_version}): the "
            "is_python_space seam moved; re-sync src/char_class_impl.rs"
        )

    def test_file_separators_are_python_space(self) -> None:
        """The documented seam inside the exhaustive pin: U+001C..U+001F are
        ``\\s`` for the chain (and ``str.isspace``) — the chars Rust's
        ``is_whitespace`` misses and ``is_python_space`` adds back."""
        pat = re.compile(r"\s")
        for cp in range(0x1C, 0x20):
            ch = chr(cp)
            assert pat.match(ch) is not None and ch.isspace(), hex(cp)


# --- the hand corpus: every rule crux plus its adversarial combinations ---------------

# Full-shape vendor tokens, assembled at runtime (adjacent-string
# concat): push protection scans the pushed blobs for the contiguous
# shape, so the token exists only in memory — the joined values are the
# same spellings the vectors pin (see tests/test_secret_grammars.py).
_AWS_ID = "AKIA" "B2C4E6G8H1J3K5M9"
_ASIA_ID = "ASIA" "IOSFODNN7EXAMPLE"
_STRIPE_LIVE = "sk_live_" "4eC39HqLyjWDarjtT1zdp7dc"
_STRIPE_TEST = "sk_test_" "4eC39HqLyjWDarjtT1zdp7dc"
_GH_TOKEN = "ghp_" "aB3xY9kL2mN5pQ7rS4tU8vW1xY6zA0bC3dEF"

_CORPUS: list[str] = [
    # DETAIL, real newlines: blank line left behind, CRLF's \r consumed with
    # the line, leading [ \t] part of the line, HINT/CONTEXT kept, near-miss
    # names not matched, end-of-text line, whole-line deletion.
    "duplicate key\nDETAIL:  Key (id)=(9) exists.",
    "duplicate key\r\nDETAIL:  Key (id)=(9) exists.\r\nHINT: x",
    "\t DETAIL: v\nnext",
    "DETAIL: x\ny",
    "x\nDETAIL: tail",
    "pre\nDETAIL: v and everything to EOL\nHINT: h",
    "boom\nDETAIL: one\nHINT: keep\nCONTEXT: keep2\nDETAIL: two\nend",
    "  DETAILX: v\ndetail: v\nDETAIL v\nnext",
    "a\rDETAIL: cr-only line endings\nb",
    # DETAIL, repr-flattened: closing quote kept, escaped CRLF, consecutive
    # runs, interior quotes, real tab prefix vs literal \t, the three pinned
    # non-matches (no terminator; real-newline termination; quote not at
    # EOL), trailing-ws and real-newline terminations, repr inside a
    # rendered traceback.
    "PostgresError('msg\\nDETAIL:  Key (id)=(9) exists.')",
    'PostgresError("msg\\nDETAIL:  Key (id)=(9) exists.")',
    "PostgresError('msg\\r\\nDETAIL: secret')",
    "E('a\\nDETAIL: one\\nDETAIL: two')",
    "E('a\\nDETAIL: Key (x)=('val') exists.')",
    "E('a\\n\tDETAIL: v')",
    "E('a\\n\\tDETAIL: v')",
    "E('a\\nDETAIL: leaks",
    "E('a\\nDETAIL: leaks\nnext line",
    "E('a\\nDETAIL: v')  tail",
    "E('a\\nDETAIL: v')  \nnext",
    "E('a\\nDETAIL: v')\nnext",
    'E("a\\nDETAIL: v") and "tail"',
    "Traceback (most recent call last):\nJobError('dup\\nDETAIL: K=(v)')\nafter",
    "x\\nDETAIL: y\\nDETAIL: z') tail\\nDETAIL: w')",
    "a\\nDETAIL: b\\r\\nDETAIL: c')",
    # ExceptionGroup gutters: one `| `/`+ ` layer per nesting level in
    # traceback.format_exception's group rendering; a non-DETAIL header line
    # through the same gutters stays.
    "    +   | DETAIL: row-848",
    "  | DETAIL: v\nnext",
    "+\\t+ DETAIL: v",
    "||DETAIL: v",
    "\\t | \\t + DETAIL: v",
    "  | ExceptionGroup: sub-exc (1 sub-exception)\n  | DETAIL: row-8",
    "x | DETAIL: v",
    "E('m\\nDETAIL: v')])",
    "E('m\\nDETAIL: v]')",
    "E('m\\nDETAIL: v)]')",
    "E('m\\nDETAIL: v')])')",
    "E('m\\nDETAIL: v|x",
    # Fail-closed leg: delimiter misses scrub through end of line.
    "E('m\\nDETAIL: v",
    "E('a\\nDETAIL: v')  tail",
    # userinfo: the mask itself.
    "postgresql://worker:hunter2@db/prod",
    "postgresql://:SECRET@host/db",
    "postgresql://user:@host/db",
    "postgresql://user:p@ss@host/db",
    "postgresql://user:@hunter2@host/db",
    "postgresql://user:@@host/db",
    "postgresql://:@SECRET@host/db",
    "postgresql://user:pass@host/path/alice@example.com",
    "postgresql://user:pass@host?email=alice@example.com",
    "postgresql://user:pass@host#section@2",
    "a://u:p@ss@h",
    "a://u:p@h://u2:p2@h2",
    "a://u:abc://u2:p2@h2",
    "a://u:p:q@h",
    "DB+sql-x.9://u:pw@h",
    "1st://u:pw@h",
    "-st://u:pw@h",
    ".st://u:pw@h",
    "+st://u:pw@h",
    "0https://u:pw@h",
    "éhttps://u:pw@h",
    "_https://u:pw@h",
    "\u093ehttps://u:pw@h",
    "\u24b6https://u:pw@h",
    "\u4e94a://u:pw@h",
    "\u2167a://u:pw@h",
    "五a://u:pw@h",
    "a://u/v:pw@h",
    "a://u@v:pw@h",
    "a://u\u00a0v:pw@h",
    "a://u\x1cv:pw@h",
    "a://u:p\x1cq@h",
    "a://u:p\u00a0q@h",
    "a://u:p\u2028q@h",
    "a://u:p://q@h",
    "a://u:pw host",
    "a://u:pw@",
    "://u:pw@h",
    "a://:pw@h",
    "HTTP://U:PW@H",
    "http://u:p@192.168.1.1:8080/x",
    "a+b-c.d1://u:pw@h",
    "mailto:user:pass@host",
    "scheme://user:pa?password=zz@host",
    # query params: the four names, near misses, value terminators.
    "?password=x&passphrase=y&passwd=z&pwd=w",
    "?Password=x&PASSWORD=y&passwords=z&passw=w&pwdx=1&p=2",
    "?password=a b?pwd=c@d&passwd=e",
    "?password=a=b?c",
    "?password=&x=1",
    "?pwd=",
    "host/db?password=x",
    "?password=a\x1cb",
    "?password=a\u00a0b",
    "a?password=1?pwd=2",
    "&password=1&pwd=2&password=3",
    "x?passphrase=a?b&passwd=",
    # conninfo credentials: libpq keyword anchor, case-insensitive names,
    # `sslpassword`, `@` allowed inside values, single-quoted values
    # (spaces, escaped quotes/backslashes, unterminated), end-of-line
    # `=`-adjacent edges.
    "host=h password=p",
    "host=db PASSWORD='hun ter2'",
    "host='db host' password='p w' user=u",
    "password=p",
    "épassword=x",
    "_password=x",
    "1password=x",
    "apassword=x",
    "cpwd=x pwd=y",
    "?x=password=y",
    "postgresql://h/db?sslpassword=p",
    "?SSLPassword=s&key=k",
    "?password=a@b",
    "?password=a@b@c&x=1",
    "?password='a b'&x=1",
    "?password='a\\'b'&x=1",
    "?password='a\\\\'&x=1",
    "?password='unterminated",
    "?password='unterminated &password=x",
    "?password='multi\nline real-nl'&x=1",
    "password='a\\'\\'' x",
    "?pwd=a?password=b",
    " password=a&password=b",
    "?password=a=password",
    # The extended key set (uri_query_creds_extended): the ops-standard
    # names the adoption verdict flagged plus the evidenced `_token`
    # family and cloud/webhook/OAuth/signing names, near misses (longer
    # names whose tails are keys: api_key inside xapi_key), the
    # delimiter boundaries, values spanning to end of text, quoted
    # values, the shared-five vectors byte-identical under the
    # superset lane.
    "?sig=abc&x=1",
    "?api_key=abc&x=1",
    "?apikey=abc",
    "?key=abc",
    "?access_key=ABCDEF&sig=xyz",
    "?sv=2020&sig=sha%3Dabc&sas_token=tok",
    "?token=abc&next=5",
    "?secret=abc&passkey=p&auth=q",
    "?SIG=abc&Api_Key=x&TOKEN=y",
    "?oauth_token=abc&key=abc",
    "?auth_token=abc&x=1",
    "?aws_secret_access_key=abc&x=1",
    "?aws_session_token=abc&secret_access_key=abc",
    "?client_secret=abc&client_assertion=abc",
    "?signing_secret=abc&webhook_secret=abc",
    "?session_token=abc&bearer_token=abc",
    "?private_key=abc&account_key=abc",
    "?secret_key=abc&shared_key=abc",
    "?xaws_secret_access_key=abc&xclient_secret=abc",
    "?xapi_key=abc&xkey=abc",
    "?pw=abc&x=1",
    "?PW=abc&Pwd=y&pwx=z&xpw=1",
    "?pw='q r'&next=2",
    "page?key=abc",
    "&&key=abc",
    "??key=abc",
    "?xkey=abc",
    "xkey=abc",
    "?key=a=b",
    "?key=",
    "?key",
    "?key=a b?key=c",
    "?key='a b'&x=1",
    "?key='unterminated &sig=x",
    "https://h/p?sig=abc",
    "?key=abc&next=1",
    "?sig=to_end_of_string_no_terminator",
    "?password=still_the_shared_five&passphrase=x",
    # chain shapes: both credential shapes on one DSN, embedded param inside
    # a userinfo password, the DETAIL-eats-the-@ order interaction, an
    # escaped DETAIL inside a would-be password, mixed real text.
    "postgresql://worker:S3cr3t@db/prod?password=fallback",
    "pg://u:p\\nDETAIL:x@h')",
    "pg://u:p\\r\\nDETAIL:x@h')",
    "pg://u:p\\n||+DETAIL:x@h')",
    "pg://u:hunter2\\n    +   | DETAIL:x@h')",
    "pg://u:hunter2\\n\t| DETAIL:x@h')",
    "pg://u:hunter2\\nDETAIL:no-at')",
    "pg://u:foo\\r\\r\\nDETAIL:x@h')",
    "pg://u:foo\\r\\nbar\\r\\nDETAIL:x@h')",
    "pg://u:pw@h\\nDETAIL:email=a@b,ssn=123')",
    "pg://u:p@ss\\nDETAIL:x@h')",
    "pg://u:pw@h\\nDETAIL:  Key (email)=(a@b)')",
    "pg://u:pw@db:5432/app\\nDETAIL:  Key (email)=(a@b)')",
    "pg://u:\\nDETAIL:x@h')",
    "pg://u:\\n    +   | DETAIL:x@h')",
    "https://example.com:8080\\nDETAIL:connection refused')",
    "https://example.com:8080/api\\nDETAIL:connection refused')",
    "a://u:p\\nDETAIL:x@h",
    "a://u:p@h more text?password=zz",
    "postgres://w:pw@a.b/c?passphrase=sec&other=1",
    "JobError('pg://u:pw@h/db')\nDETAIL:  Key (k)=('v') s.",
    "DETAIL: a pg://u:pw@h and ?password=x\nnext",
    "",
    "no rules fire here at all",
    "x",
    "\n",
    "\\n",
    "\\nDETAIL:",
    # secret_tokens: every grammar firing, its near
    # misses, and its interaction with the established chain. All tokens
    # SYNTHESIZED (the documented-shape spellings; see
    # tests/test_secret_grammars.py for the per-grammar citations).
    _AWS_ID,  # exact 16-tail AWS shape
    f"key={_AWS_ID} ok",  # punctuation boundary fires
    f"-{_AWS_ID}",  # hyphen left boundary fires for unambiguous prefixes
    f"build-hf_{'a' * 20}",  # hyphen left boundary fires for Hugging Face
    # Hyphen-preceded table rows: every unambiguous vendor prefix in the
    # secret surface's canonical grammar accepts a literal `'-'` left
    # boundary, so each row no existing case places on a hyphen boundary
    # (`-AKIA…` and `build-hf_…` above already do) gets its own minimal
    # synthesized token. This keeps a per-row drift (a mistyped tail class,
    # a lost hyphen flag) a parity failure instead of a silent coverage
    # hole.
    f"-{_ASIA_ID}",
    f"-github_pat_{'a' * 22}",
    f"-glagent-{'a' * 20}",
    f"-glsoat-{'a' * 20}",
    f"-glffct-{'a' * 20}",
    f"-glpat-{'a' * 20}",
    f"-glrtr-{'a' * 20}",
    f"-glcbt-{'a' * 20}",
    f"-glptt-{'a' * 20}",
    f"-glimt-{'a' * 20}",
    f"-gloas-{'a' * 20}",
    f"-glft-{'a' * 20}",
    f"-gldt-{'a' * 20}",
    f"-glrt-{'a' * 20}",
    f"-glwt-{'a' * 20}",
    f"-{_GH_TOKEN}",  # the `gh?_` lane (the secret surface's own base62 tail)
    f"-gsk_{'a' * 20}",
    f"-sk-svcacct-{'a' * 20}",
    f"-sk-proj-{'a' * 20}",
    f"-sk-ant-{'a' * 20}",
    f"-sk_live_{'a' * 24}",
    f"-sk_test_{'a' * 24}",
    f"-pk_live_{'a' * 24}",
    f"-pk_test_{'a' * 24}",
    f"-rk_live_{'a' * 24}",
    f"-rk_test_{'a' * 24}",
    f"-pypi-AgE{'a' * 50}",
    f"-pat{'a' * 14}.{'a' * 64}",
    f"-AccountKey={'a' * 40}",
    f"-AIza{'a' * 35}",
    f"-azxdev_{'a' * 20}",
    f"-fw_{'a' * 20}",
    f"-whsk_{'a' * 24}",
    f"-ya29.{'a' * 20}",
    f"-npm_{'a' * 36}",
    f"-SG.{'a' * 22}.{'a' * 43}",
    f"-_gitlab_session={'a' * 40}",
    # The Standard Webhooks `whsec_` tail class itself carries `'-'`, so a
    # dashed webhook secret pins the reference's `whsec` class on both
    # boundaries (its 24th byte is a `-`, not a padding char).
    f"whsec_{'a' * 23}-x",
    f"-whsec_{'a' * 23}-x",
    "prefix-xoxb-1-2-abc123",  # the Slack section lane accepts a hyphen lead
    # The hyphen-DENIED short lowercase heads: a literal `'-'` must not make
    # them fire (kebab-case prose), the mirror of the rows above.
    f"-ak-{'a' * 20}",
    f"-fw-{'a' * 20}",
    f"-wk-{'a' * 20}",
    f"-wd-{'a' * 43}",
    f"-w-{'a' * 43}",
    # The guarded minted gateway bands: a random-shaped 32-char tail fires
    # at both heads on a clean boundary, its slug-shaped counterparts stay
    # identity, and the hyphen boundary keeps both heads out.
    "w-" + "aA1z" * 8,
    "wa-" + "aA1z" * 8,
    "w-AbCdEf0123456789_GhIjKlMnOpQrStUv",
    "wa-AbCdEf0123456789_GhIjKlMnOpQrStUv",
    "w-north-west-energy-rfp-2026-annual-report-final",
    "wa-north-west-energy-rfp-2026-annual",
    "wa-State-Department-Of-Ecology-2026",
    "wa-WashingtonStateDeptOfEcologyWaAb",
    "wa-550E8400-e29B-41D4-A716-446655440000",
    "w-0123456789abcdef0123456789abcdef",
    "-w-AbCdEf0123456789_GhIjKlMnOpQrStUv",
    "-wa-AbCdEf0123456789_GhIjKlMnOpQrStUv",
    f"-xai-{'a' * 20}",
    f"-cn-{'a' * 12}.{'a' * 43}",
    f"my_{_AWS_ID}",  # underscore stays blocked
    f"env_hf_{'a' * 20}",  # underscore stays blocked
    "deploy-cn-north-1-production-service-v2",  # kebab-case short head stays untouched
    "locale-sk-slovakia-translations-bundle",  # kebab-case bare sk- stays untouched
    "-Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc",  # hyphen-preceded Bearer stays untouched
    "-0123456789abcdef0123456789abcdef01234567",  # hyphen-preceded 40-hex stays untouched
    _AWS_ID + "X",  # tail extended: one maximal match
    "X" + _AWS_ID,  # glued head: mid-token, no match
    _ASIA_ID,  # the temporary-credential prefix
    "xox" "b-123456789012-1234567890123-abcdefghijklmnop",
    "XOXB-1-2-ABCDEF",  # the cited grammar is case-insensitive
    "xoxb-abc",  # no digit section: no match
    _STRIPE_LIVE,
    _STRIPE_TEST + "9extra",  # maximal tail rides along
    "sk_live_abc",  # 23 tail chars: no match
    _GH_TOKEN,
    _GH_TOKEN + "x",  # 37 base62: one maximal match
    _GH_TOKEN + "_suffix",  # _ ends the tail
    "0123456789abcdef0123456789abcdef01234567",  # legacy 40-hex class
    "commit 0123456789abcdef0123456789abcdef01234567 ok",
    "0123456789abcdef0123456789abcdef012345678",  # 41 hex: no match
    "x0123456789abcdef0123456789abcdef01234567",  # word-glued: no match
    "-----BEGIN RSA PRIVATE KEY-----\naaa\n-----END RSA PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----\naaa\n-----END PRIVATE KEY-----",  # no words
    f"token {_AWS_ID}\\nDETAIL: v",  # escaped pass feeds the rule
    f"DETAIL:  Key (ak)=({_AWS_ID}) exists.",  # line deleted first
    f"pg://u:{_AWS_ID}@h",  # userinfo masks the password first
    f"host=h password={_AWS_ID}",  # conninfo masks the value first
    "AKIA~3aa8d1d0bb1a",  # a token is a fixed point: never re-fires
    "xoxb~3aa8d1d0bb1a and ghp_~3aa8d1d0bb1a",
    # The protocol rules: Authorization headers in every frame, OAuth
    # token parameters, bare JWTs, presigned-URL signatures, and the
    # upgraded conninfo spacing/quote legs — plus their near misses and
    # the cross-rule order shapes (auth before jwt, oauth before the
    # query/signature passes).
    "Authorization: Bearer abc.def-123",
    "Authorization: Token abc",
    "Authorization: Basic dXNlcjpwYXNz",
    "aUTHORIZATION: bEaReR abc",
    # The extended lane's structural value grammar: parameter lists with
    # literal and escaped quotes (the flattened-log spelling), an escaped
    # quote inside a value, an unclosed value (fail closed), a later
    # escaped parameter after an unquoted one, and a scheme-less opaque run.
    r'Authorization: Digest username="Mufasa", realm="x"',
    r'Authorization: Digest username=\"Mufasa\", realm=\"x\"',
    r'Authorization: Digest algo=MD5, username=\"bob\"',
    r'Authorization: Digest username=\"a\\\"b\", realm=\"x\"',
    r'Authorization: Digest username=\"bob',
    r'Authorization: Digest username=\"abcdef", realm=\"x\"',
    'Authorization: Digest realm="x", username=, response="deadbeef"',
    (
        "Authorization: AWS4-HMAC-SHA256 "
        "Credential=AKIA1234567890/aws4_request, SignedHeaders=, Signature=fe5f1024"
    ),
    'Authorization: Digest username=, response="deadbeef"',
    "Authorization: Digest realm=\u00a0secret123456",
    'Authorization: Digest nonce=YWJj=, response="deadbeef"',
    'Authorization: Digest realm="x", response="abc" status=401',
    "Authorization: AWS4-HMAC-SHA256 "
    "Credential=AKIA/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range",
    "Proxy-Authorization: Basic dXNlcjpwYXNz",
    "Authorization: abcdefghijklmnop1234",
    "Authorization: InvalidSignature",
    '\"Authorization\": \"Bearer abc\"',
    "'Authorization': 'Bearer abc'",
    '\\\"Authorization\\\": \\\"Bearer abc\\\"',
    (
        r'{"msg": "curl -H \"Authorization: Bearer abcdef\" '
        r'https://api.example.com/v1", "status": 401}'
    ),
    r'{"msg": "curl -H \'Authorization: Bearer abcdef\' https://api.example.com/v1"}',
    r'\\"Authorization: Bearer abcdef" trailing',
    r'body="{\"Authorization\": \"tok1234567890123 ' * 4,
    "?pa\u017fsword=secret",
    "pa\u017fsword=secret",
    "?ap\u0131_key=secret",
    "sent bearer abc123 ok",
    "Basic information follows",
    "Token revocation is next",
    # The bare arm's guards: a value must clear 16 UTF-8 BYTES and carry an
    # ASCII digit, so prose and short/letter-only values survive while a
    # guarded credential masks under any of the three scheme heads.
    "bearer bond custodian",
    "bearer of bad news",
    "token revocation service",
    "basic authentication reviewer",
    "Bearer abcdefghijklmnop",
    "Token abcdefghijklmnop",
    "Basic abcdefghijklmnop",
    "Bearer a12345678901234",
    "Token a12345678901234",
    "Basic a12345678901234",
    "Bearer a123456789012345",
    "Token ghp_0123456789abcdef",
    "Basic dXNlcjpwYXNzMTIzNDU2",
    # The opt-in bare-Bearer rule: the strong and hyphenated shapes, the
    # prose it deliberately spares, the conditional `:` boundary, the
    # non-consuming rejection, and the combined pass with `auth_headers`.
    "Bearer status-secret",
    "BEARER api-token",
    "Bearer ab1234",
    "bearer ab1234",
    "Bearer abc.def",
    "Bearer abCdef",
    "Bearer abCdef=",
    "Bearer secretword",
    "bearer non-transferable",
    "bearer co-signer",
    "bearer status-secret",
    "Bearer Authorization: Bearer ab1234",
    "Bearer short Bearer ab1234",
    "Bearer a:b Bearer ab1234",
    "Bearer ***",
    "fooBearer ab1234",
    "Bearer abcdefg-",
    "curl -H 'Bearer status-secret'",
    "Authorization: Bearer short Bearer ab1234",
    "Authorization: Bearer status-secret",
    # Doubled-scheme headers and wide overlaps: both grammars scan
    # independently and union overlapping spans.
    "Authorization: Bearer Bearer ab1234",
    "Authorization: Token Bearer status-secret",
    "Authorization: Basic Bearer ab1234",
    "Authorization: Bearer Bearer\tab1234",
    '"Authorization": "Bearer Bearer ab1234"',
    "'Authorization': 'Bearer Bearer status-secret'",
    "Authorization: Bearer (Bearer ab1234)",
    "Authorization: Bearer Bearer Bearer ab1234",
    "Bearer ab1234)abcdefghijklmnop",
    # Punctuation-delimited bare credentials: the token masks and the
    # delimiter stays, the phrase-closing colon is judged separately from the
    # reserved `key:` anchors that must not be overwritten as token values,
    # and a colon inside token material is value content.
    "Bearer abc123secret: token expired",
    "Bearer abc123secret!",
    "Bearer abc123secret?",
    "Bearer abc123secret#",
    "Bearer abc123secret&next=1",
    "Bearer abc123secret|",
    "Bearer abc123secret:",
    "Bearer abc123secret\\n",
    "Bearer abc123secret\\t",
    "Bearer abc123secret:expired",
    "Bearer YWJjMTIz==:",
    '"Bearer abc123secret"&k=v',
    "Bearer https://example.com",
    "Bearer host:8080",
    "Bearer user:pass",
    'Bearer key:"val"',
    'WWW-Authenticate: Bearer realm="#1"',
    'WWW-Authenticate: Bearer realm="!admin"',
    'Bearer realm="\\nval"',
    "Bearer x-api-key=!secret",
    "Bearer api_key= secret",
    "Bearer x-proxy_authorization: secret",
    # Colon-terminated key/header frames: the bare lane keeps the name so the
    # downstream `cookie_headers`/`oauth_tokens`/`api_key_headers` rules still
    # fire, and the punctuation-delimited `=` anchors stay monotonic under
    # `LOG_RULES_ALL`.
    "Bearer access_token: secret123",
    "Bearer Set-Cookie: sid=secret123",
    "Bearer accessToken: secret123",
    # The classification seam at the value's right boundary and the left
    # anchor: Python whitespace (NBSP, U+001C) ends a run cleanly, a
    # zero-width space does not, and a non-ASCII prefix is not an ASCII word
    # byte on either side.
    "Bearer ab1234\u00a0",
    "Bearer ab1234\u001c",
    "Bearer ab1234\u200b",
    "Bearer ab1234\u093e",
    "\u24b6Bearer ab1234",
    "éBearer ab1234",
    # Unicode case-fold neighbors of ASCII letters (`ſ`, `İ`, `ı`, `K`): none
    # is an ASCII word byte, so the left boundary admits them while the head
    # still folds Unicode case (`Baſic`, `ToKen`, `Basİc` below).
    "\u017fBearer ab1234",
    "\u0130Bearer ab1234",
    "\u0131Bearer ab1234",
    "\u212aBearer ab1234",
    "\u017fAuthorization: Bearer x1",
    "\u0130Authorization: Bearer x1",
    "\u0131Authorization: Bearer x1",
    "\u212aAuthorization: Bearer x1",
    "\u017faccess_token=x1",
    "\u017fsig=abc123",
    "\u017fpassword=secret",
    # The separator is `[ \t]+` only: a Unicode space there is not the rule's
    # grammar, while it does end a token run on the value side.
    "Bearer\u00a0ab1234",
    "basic\tdXNlcjpwYXNzMTIzNDU2",
    "Bearer " + "é" * 8 + "0",
    "Bearer " + "é" * 7 + "0",
    "Bearer " + "\u0660" * 16,
    "Bearer " + "\uff15" * 16,
    # A rejected bare candidate is not consumed: the scheme inside its value
    # still answers at its own position.
    "Bearer Basic dXNlcjpwYXNzMTIzNDU2",
    "Bearer Authorization: Bearer short",
    "aBearer a123456789012345",
    "Ba\u017fic dXNlcjpwYXNzMTIzNDU2",
    "To\u212aen ghp_0123456789abcdef",
    "Bas\u0130c dXNlcjpwYXNzMTIzNDU2",
    "Authorization: Bearer\nabc",
    "Authorization: Bearer",
    "README Authorization: Bearer abc",
    "?access_token=a1&x=1",
    "&refresh_token=b2",
    "accessToken=c3",
    "refreshToken: c3",
    '\"id_token\": \"d4\"',
    "'idToken': 'd4'",
    "?ACCESS_TOKEN=x1",
    "?xaccess_token=v",
    "?access_token=&x=1",
    "?access_token=a1&next=2",
    "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHc0FK",
    "a.eyJhbGciOiJIUzI1NiJ9.c.example",
    "eyJa.b.c",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.-",
    "?X-Amz-Signature=abc123&x=1",
    "&X-Amz-Security-Token=a%2Bb",
    "?X-Amz-Security-Token=QUJD+REVG/R0hJ==&next=1",
    "?X-Amz-Security-Token=/path/to/cred==&next=1",
    "?X-Goog-Signature=+leading/plus=",
    "?X-Goog-Signature=QUJD+REVG/R0hJ",
    '{"url": "https://s3/k?X-Amz-Security-Token=QUJD+REVG/R0hJ=="}',
    "if sig==1:",
    "signature==None",
    "?sig=***",
    "Signature=abc\u017f",
    "X-Goog-Signature=s1",
    "signature=s1",
    "sig=a%2Bb_c-d",
    "?signaturex=abc",
    "?xsig=abc",
    "ok=1&user=abc",
    "host=db pwd = 'my''pass' password = \"secret\"",
    "password = spaced",
    "password =  'a b'",
    "host=db pwd='a\\'b'",
    "host=db pwd = ''",
    "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmN",
    "https://u:pw@h/p?access_token=a1&X-Amz-Signature=s1&password=p1",
    # Cross-rule round interactions, i.e. inputs the public call's bounded
    # fixed-point loop exists for: a param mask deletes the `/` or glued
    # suffix capping the userinfo password run (two value-changing rounds).
    "x://u:p&pwd=a/b&x@h",
    "x://u:p&pwd='a'/b&x@h",
    # A `?` before any `:` is a hard authority terminator, so the same param
    # mask never arms the userinfo rule behind it.
    "x://u?pwd=a/b&:pw@h",
    "x://u?pwd='a'/b&:pw@h",
    "postgresql://user@contoso.com:pass@host/db",
    "postgresql://user@tenant:p@ss@host/db",
    "postgresql://user:p@ss:word@host",
    "https://user@example.com:443",
    "http://a?b:c@d",
    "http://a#b:c@d",
    # cookie_headers and promoted AWS_SECRET_ACCESS_KEY= shapes.
    "Cookie: sid=abc; theme=dark",
    'Set-Cookie: sid="abc"; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly',
    "cookie: __Host-sid=xyz; a=1",
    "SET-COOKIE: empty=; sid=secret",
    '{"Cookie": "sid=abc; b=2", "ok": 1}',
    '{"set-cookie": "sid=abc"}',
    "{'Cookie': 'sid=abc; b=2', 'ok': 1}",
    r'\"Cookie\": \"sid=abc; b=2\"',
    r"\'Set-Cookie\': \'sid=abc; Path=/\'",
    "curl -H 'Cookie: sid=\"abc\"; b=2' https://example.com",
    (
        r'{"msg": "curl -H \"Cookie: sid=abc\" '
        r'https://api.example.com/v1", "status": 401}'
    ),
    r'{"msg": "curl -H \'Cookie: sid=abc\' https://api.example.com/v1"}',
    r'\\"Cookie: sid=abc" trailing',
    "Error('Cookie: sid=abc')",
    "Cookie: a=1; b=2\r\nNext-Header: ok",
    r"'Host: a\r\nCookie: sid=abc\r\nUA: b'",
    r"Cookie: sid=a\nNext: ok",
    r"Cookie: sid=a\rNext: ok",
    '{"msg":"request had cookie: sid=abc","level":"INFO","request_id":"r1"}',
    (
        '{"ts":"2026-06-01T00:00:00Z",'
        '"msg":"inbound headers: Cookie: sid=abc; theme=dark",'
        '"level":"INFO","request_id":"r1"}'
    ),
    r'{"msg":"hdr Cookie: sid=\"abc\"; theme=dark","level":"INFO"}',
    '["req Cookie: sid=abc", "other"]',
    "{'msg': 'req Cookie: sid=abc', 'level': 'INFO'}",
    "Cookie: ***",
    "Set-Cookie: ***",
    'Cookie: theme="dark", session=SECRETVALUE',
    "Cookie: a=\"foo', bar\", b=SECRET",
    'Cookie: prefs="v1", "opaque_cookie_val", session=SECRETVALUE',
    'Cookie: theme="dark", "user": "ada"',
    'Cookie: theme="dark"\r\nHost: example.com',
    r'Cookie: theme="a\\", session=SECRET',
    '{"msg": "hdr Cookie: theme=\'dark\', session=SECRET", "user": "ada"}',
    "{'msg': 'hdr Cookie: theme=\"dark\", session=SECRET', 'user': 'ada'}",
    '["req Cookie: theme=\'dark\'", "other"]',
    '["req Cookie: name=O\'Brien", "other"]',
    r'["hdr Cookie: sid=foo\\", "safe"]',
    '["req Cookie: theme=\'unclosed", "other"]',
    "Cookie: theme='a\", \"session=SECRETVALUE\"",
    'msg="x" Cookie: theme=\'a", "session=SECRETVALUE"',
    r'''{'payload': '{"msg": "hdr Cookie: theme=\\"dark\\", session=SECRET''',
    'x-api-key: Cookie: theme="dark", session=SECRETVALUE',
    "cookie: chocolate chip",
    "No cookie: retrying",
    '{"cookie": "enabled"}',
    "accept_cookie: sid=abc",
    "my-cookie: sid=abc",
    "X-Cookie: sid=abc",
    "Cookie2: sid=abc",
    "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
]

# --- generated grids: the combinatorial neighborhoods of each crux -------------------

_USERINFO_GRID_PREFIX = ["", " ", "-", "0", "é", "\u093e", "_", ".", "\u4e94", "(", "'"]
_USERINFO_GRID_SCHEME = ["a", "https", "HTTPS", "a+b", "a-b.c", "a1", "1a", "-a", "a-"]
_USERINFO_GRID_USER = ["u", "", "u.v", "u+v", "ü"]


def _userinfo_grid() -> list[str]:
    out = []
    for prefix, scheme, user in itertools.product(
        _USERINFO_GRID_PREFIX, _USERINFO_GRID_SCHEME, _USERINFO_GRID_USER
    ):
        out.append(f"{prefix}{scheme}://{user}:pw@h")
    return out


# The full-userinfo mode's neighborhoods: the same prefix/scheme seams as the
# password grid, crossed with every authority shape the widest mode decides
# differently — passwordless userinfo, empty and colon-only userinfo, an
# authority with no `@` (a host, `host:port` included), multi-`@` userinfo,
# and an authority-inline escaped `DETAIL:` marker both with and without a
# candidate before it.
_USERINFO_FULL_GRID_USERINFO = [
    "token@h",
    "u:pw@h",
    "u:@h",
    ":pw@h",
    "@h",
    ":@h",
    "::@h",
    "u:p@ss@h",
    "user@contoso.com:p@h",
    "example.com:8080",
    "example.com",
    "token@h\\nDETAIL:x",
    "u:p@ss\\nDETAIL:x",
    "u:pw\\n    +   | DETAIL:x",
    "@h\\nDETAIL:x",
    ":\\nDETAIL:x",
    "example.com\\nDETAIL:x",
]


def _userinfo_full_grid() -> list[str]:
    # The boundary seams the scheme check shares with the password grid (`""`
    # at text start, a non-word space, a word char, and an Other_Alphabetic
    # mark CPython's `\w` rejects) over the full scheme alphabet, crossed with
    # every authority shape above.
    out = []
    for prefix, scheme, authority in itertools.product(
        ["", " ", "_", "\u093e"], _USERINFO_GRID_SCHEME, _USERINFO_FULL_GRID_USERINFO
    ):
        out.append(f"{prefix}{scheme}://{authority}")
    # The widest mode's authority terminators: an `@` in a path, query, or
    # fragment is never userinfo, and a second authority still masks.
    out.extend(
        [
            "https://host/path/alice@example.com",
            "https://host?email=alice@example.com",
            "https://host#section@2",
            "mailto:a@b",
            "https://token@h postgres://u:pw@db/x",
            "a://u:p://q@h",
            "a://u:abc://u2:p2@h2",
            "pg://u:pw@db:5432/app\\nDETAIL:  Key (email)=(a@b)')",
        ]
    )
    return out


# The two authority delimiter tiers, as a table: a bare URL followed by a log
# field (`&`, `;`, `,`), a timestamped log line, the framed JSON and repr
# spellings, and the shapes a password's sub-delimiters must stay inside. Each
# row is a real log-line neighbourhood the grammar decides differently from the
# pre-tier grammar, so a drift in either the scanner placement or the oracle's
# mirror fails here before it can swallow a field's email `@`.
_AUTHORITY_DELIMITER_FIELDS = ["&", ";", ","]


def _authority_delimiter_grid() -> list[str]:
    out = [
        # The framed spellings: double-quoted JSON with and without a port, and
        # the Python repr with single quotes (its ported variant is the
        # fail-closed case below, since a single quote no longer ends the
        # authority after the first `:`).
        '{"url":"https://example.test","email":"ada@example.test"}',
        '{"url":"https://example.test:8080","email":"ada@example.test"}',
        "{'url':'https://example.test','email':'ada@example.test'}",
        "{'url':'https://example.test:8080','email':'ada@example.test'}",
        # A password keeps every RFC 3986 sub-delimiter and an unencoded `@`:
        # the whole password masks, never a partial one.
        "postgres://user:p&ss;w=d@host",
        "postgres://user:p@ss&word@host",
        "postgresql://user@contoso.com:p&ss@host",
        "postgres://user:p'q,r(s)t@host",
        # An unencoded framing character is RFC 3986-illegal inside userinfo:
        # before any `@` (including a JSON-escaped quote) the credential stays
        # unmasked unless percent-encoded; after an earlier `@`, only the
        # prefix before that earlier `@` masks. Each Tier 1 framing character
        # also appears unpaired so removing any single member is caught.
        "postgres://user:p[a]ss@host",
        "postgres://user:p%5Ba%5Dss@host",
        "postgres://user:p{q}ss@host",
        'postgres://user:p"q@host',
        "postgres://user:p[qss@host",
        "postgres://user:p]qss@host",
        "postgres://user:p{qss@host",
        "postgres://user:p}qss@host",
        "postgres://user:p<qss@host",
        "postgres://user:p>qss@host",
        'postgres://user:p"qss@host',
        "postgres://svc:Xk9@m2[Qz@db.internal/prod",
        r'{"dsn":"postgres://svc:Xk9\"m2@db.internal/prod"}',
        # A framed credential: the closing frame's hard terminator bounds the
        # password, and the field after it stays intact. The single-quoted
        # repr is the same fail-closed shape as the ported repr above.
        '{"dsn":"postgres://u:pw@db","email":"ada@example.test"}',
        "<https://u:pw@h> <mailto:ada@example.test>",
        "{'dsn':'postgres://u:pw@db','email':'ada@example.test'}",
        # A bare authority token ends at the first log delimiter before `:`, so
        # the field after it keeps its `@` for the contact-email pass. With a
        # canonical port the first `:` precedes the delimiter, so the port
        # boundary ends the authority instead (see the matrix below).
        "https://token@host&email=ada@example.test",
        "https://token@host;email=ada@example.test",
        "https://token@host:8080&email=ada@example.test",
        "https://token@host:8080;email=ada@example.test",
        "https://token@host:8080,email=ada@example.test",
        "https://token@db.internal:8080&email=ada@example.test",
        # IPv6 hosts: the `[`/`]` framing characters are hard terminators after
        # the `@`, so a bracketed host and its port stay intact.
        "http://u:p@[::1]:8080/x",
        "http://u:p@[::1]:8080&x=1",
        "https://[::1]:8080\\nDETAIL:x",
        # Ported origins and ported passworded DSNs are covered in the ported
        # matrix below; this keeps the portless passworded DSN alongside them.
        "dsn=postgres://user:pass@db.internal&email=ada@example.test",
        # An unencoded log delimiter in a username reads as a field boundary.
        # Every member of Tier 2 (`& ; , ' ( )`) appears alone pre-colon.
        "a://user&name:pass@host",
        "a://user;name:pass@host",
        "a://user,name:pass@host",
        "https://token&x@host",
        "a://u'x:y@h",
        "a://u(x:y@h",
        "a://u)x:y@h",
        # Pre-colon vs post-colon log delimiter before an escaped `DETAIL:`
        # marker: pre-colon stops the authority before the marker is reached,
        # whereas post-colon stays inside the password and hits the boundary.
        r"pg://u&x:hunter2\nDETAIL:y@h",
        r"pg://u:hunter2&x\nDETAIL:y@h",
    ]
    for field, scheme in itertools.product(_AUTHORITY_DELIMITER_FIELDS, ["https", "a"]):
        out.append(f"url={scheme}://example.test{field}email=ada@example.test")
        out.append(f"{scheme}://example.test{field}email=ada@example.test")
        out.append(
            f"url={scheme}://example.test{field}ts=10:00:00{field}email=ada@example.test"
        )
    # The canonical-port boundary: a bare origin whose `:port` is followed
    # immediately by `&`, `;`, or `,` and a `key=` field stops there. Every host
    # shape the host prefix accepts, both port edges, a timestamped middle
    # field, an empty value, and the near-miss host/key tails whose fail-closed
    # mask must stay.
    for host, field in itertools.product(
        ["example.test", "127.0.0.1", "localhost", "pg_primary"],
        _AUTHORITY_DELIMITER_FIELDS,
    ):
        out.append(f"url=https://{host}:8080{field}email=ada@example.test")
    for port in ["1", "80", "443", "5432", "65535"]:
        out.append(f"url=https://example.test:{port}&email=ada@example.test")
    for port in ["0", "00", "007", "08080", "65536", "99999", "100000"]:
        out.append(f"url=https://example.test:{port}&email=ada@example.test")
    for host in ["", "user@", ".", "-", "user+tag", "a$b"]:
        out.append(f"url=https://{host}:8080&email=ada@example.test")
    out.extend(
        [
            "url=https://example.test:8080&ts=10:00:00&email=ada@example.test",
            "url=https://example.test:8080&a=&email=ada@example.test",
            "url=https://example.test:8080&op==1&email=ada@example.test",
            "url=https://example.test:8080&_x=1&email=ada@example.test",
            "url=https://example.test:8080&a.b-c_d=1&email=ada@example.test",
            "url=https://example.test:8080&=ada@example.test",
            "url=https://example.test:8080&1=2@host",
            "url=https://example.test:8080&ada@example.test",
            "https://user@contoso.com:8080&email=ada@example.test",
            "https://a@b@host:8080&email=ada@example.test",
            "dsn=postgres://user:pass@db.internal:5432&email=ada@example.test",
            "https://u:p@ss:8080&k=v@host",
            "https://user:p@S3CRET:8080&k=v@host",
            # Disclosed ambiguity: a port-shaped password reads as a bare
            # origin; percent-encoding the delimiter restores the mask.
            "https://user:8080&email=ada@example.test",
            "https://user:8080@host",
            "https://user:8080%26email=ada@example.test",
            "https://user@contoso.com:8080%26email=ada@example.test",
            # Escaped `DETAIL:` retains precedence over the widened authority.
            r"https://token@host:8080&email=ada@example.test\nDETAIL:x",
        ]
    )
    return out


_ESCAPED_GRID_OPENER = ["", "E('", 'E("', "x ", "\n", "''"]
_ESCAPED_GRID_ESC_NL = ["\\n", "\\r\\n"]
_ESCAPED_GRID_WS = ["", " ", "\t", " \t "]
_ESCAPED_GRID_PAYLOAD = ["v", "K=('q')", "a\\nb", "v'", "v')", "secret@host", "a b"]
_ESCAPED_GRID_TERMINATOR = [
    "",
    "\\n",
    "\\r\\n",
    "'",
    "')",
    "'  ",
    "')  ",
    "'')",
    "' x",
    "\n",
    "\\n\\n",
    "x'",
    # `)`/`]` closer runs at the tail of a nested repr.
    "')])",
    "']])",
    "']) ')",
    "' x])",
]


def _escaped_grid() -> list[str]:
    out = []
    for opener, esc_nl, ws, payload, term in itertools.product(
        _ESCAPED_GRID_OPENER,
        _ESCAPED_GRID_ESC_NL,
        _ESCAPED_GRID_WS,
        _ESCAPED_GRID_PAYLOAD,
        _ESCAPED_GRID_TERMINATOR,
    ):
        out.append(f"{opener}{esc_nl}{ws}DETAIL:{payload}{term}")
    return out


_PARAM_GRID_DELIM = ["?", "&"]
_PARAM_GRID_NAME = [
    "password",
    "passphrase",
    "passwd",
    "pwd",
    "sslpassword",
    # Case permutations (case-insensitive libpq names) and near misses.
    "Password",
    "PASSWORD",
    "PaSsWd",
    "SSLPASSWORD",
    "sslpassword",
    "passwords",
    "passwo",
    "pwdx",
    "pass",
    "p",
    # The extended key set (uri_query_creds_extended) and its near
    # misses: the longest-first suffix overlaps, the lookbehind-blocked
    # word-char tails.
    "sig",
    "api_key",
    "apikey",
    "key",
    "access_key",
    "sas_token",
    "token",
    "secret",
    "passkey",
    "auth",
    "pw",
    "Api_Key",
    "SAS_Token",
    "oauth_token",
    "xkey",
    "keys",
    "pwx",
]
_PARAM_GRID_VALUE = [
    "x",
    "",
    " ",
    "a b",
    "a&b",
    "a@b",
    "a=b",
    "***",
    "a\\nb",
    "x://y:z",
    # Quoted libpq values: spaces, escaped quote and backslash,
    # unterminated, empty quotes.
    "'a b'",
    "'a\\'b'",
    "'a\\\\'",
    "'unterminated",
    "''",
]
_PARAM_GRID_TAIL = ["", "&n=1", " x", "@h", "\n", "?password=2"]


def _param_grid() -> list[str]:
    out = []
    for delim, name, value, tail in itertools.product(
        _PARAM_GRID_DELIM, _PARAM_GRID_NAME, _PARAM_GRID_VALUE, _PARAM_GRID_TAIL
    ):
        out.append(f"pre {delim}{name}={value}{tail}")
    return out


# The bare-scheme guard grid: the bare `auth_headers` arm is the one place the
# grammar's pattern alone is not the whole rule (the value must also clear 16
# UTF-8 bytes and carry an ASCII digit), so its seams are crossed here rather
# than left to the hypothesis alphabets, which cannot spell a scheme: the byte
# vs codepoint floor, ASCII vs Unicode digits, the scheme's IGNORECASE folds,
# the horizontal-only separator, and the non-consuming rejection that lets a
# scheme inside a rejected value answer at its own position (the `Bearer `
# prefix rows). Value terminators and value-class edges are the `_CORPUS`
# rows' job.
_BARE_AUTH_GRID_PREFIX = ["", "x", "Bearer ", "Authorization: "]
_BARE_AUTH_GRID_HEAD = ["Bearer", "bEaReR", "Token", "Basic", "Ba\u017fic", "To\u212aen"]
_BARE_AUTH_GRID_SEP = [" ", "\t", "\n"]
_BARE_AUTH_GRID_VALUE = [
    "a" * 14 + "1",  # 15 bytes, digit
    "a" * 15 + "1",  # 16 bytes, digit
    "a" * 16,  # 16 bytes, no digit
    "\u00e9" * 7 + "0",  # 15 bytes, digit
    "\u00e9" * 8 + "0",  # 17 bytes, digit
    "\u0660" * 16,  # 32 bytes, non-ASCII digits only
    "dXNlcjpwYXNzMTIzNDU2",
    "***",
]


def _bare_auth_grid() -> list[str]:
    return [
        f"{prefix}{head}{sep}{value}"
        for prefix, head, sep, value in itertools.product(
            _BARE_AUTH_GRID_PREFIX,
            _BARE_AUTH_GRID_HEAD,
            _BARE_AUTH_GRID_SEP,
            _BARE_AUTH_GRID_VALUE,
        )
    ]


# The bare-Bearer neighborhoods: the left-anchor seams, every scheme case the
# two shape lanes distinguish, the strong and hyphenated shapes with their
# near misses, and the right-boundary candidates. The shape guards are the one
# place the rule's pattern alone is not the whole rule, so they are crossed
# here rather than left to the hypothesis alphabets, which cannot spell a
# scheme.
_BARE_BEARER_GRID_PREFIX = ["", " ", "-", "0", "\u093e"]
_BARE_BEARER_GRID_SCHEME = ["Bearer", "bearer", "BEARER", "bEaReR"]
_BARE_BEARER_GRID_TOKEN = [
    "ab1234",  # strong: a digit, at the 6-byte floor
    "ab123",  # 5 bytes: below the strong floor
    "abc.def",  # strong: token punctuation
    "abCdef",  # strong: internal mixed case
    "ABcdef",  # strong: internal mixed case, uppercase opening
    "Abcdef",  # no tell: a capitalised word
    "secretword",  # no tell: a plain word
    "status-secret",  # hyphenated
    "api-token",  # hyphenated
    "ab-cdef",  # 7 bytes: 1 byte below the hyphenated floor
    "ab-cd",  # 5 bytes: below the hyphenated floor
    "-abcdefg",  # unflanked leading hyphen
    "abcdefg-",  # unflanked trailing hyphen
    "123456",  # letterless digits
    "====",  # letterless padding
]
_BARE_BEARER_GRID_TAIL = ["", " ", ":", ",", "."]


def _bare_bearer_grid() -> list[str]:
    out = [
        f"{prefix}{scheme} {token}{tail}"
        for prefix, scheme, token, tail in itertools.product(
            _BARE_BEARER_GRID_PREFIX,
            _BARE_BEARER_GRID_SCHEME,
            _BARE_BEARER_GRID_TOKEN,
            _BARE_BEARER_GRID_TAIL,
        )
    ]
    # The separator seam and the value-run edges the single-space grid cannot
    # spell: tabs (a separator), a newline (not one), `=` padding, and a
    # value run that continues into a header frame.
    out.extend(
        f"{scheme}{sep}{token}"
        for scheme, sep, token in itertools.product(
            _BARE_BEARER_GRID_SCHEME,
            ["\t", " \t", "\n"],
            ["ab1234", "ab1234=", "Authorization: Bearer ab1234", "ab1234***"],
        )
    )
    out.extend(
        f"{scheme} {token}{tail}"
        for scheme, token, tail in itertools.product(
            _BARE_BEARER_GRID_SCHEME,
            ["ab1234", "status-secret", "secretword"],
            [";", "'", '"', ")", "]", "}", ">", "\u00a0", "\x1c", "\x1f", "\u2028"],
        )
    )
    # The assignment-anchor and quote-frame neighborhoods: the guards decide on
    # what follows the value run, so the grid crosses each "followed by" shape
    # against reserved and non-reserved keys.
    out.extend(
        f"Bearer {key}{tail}"
        for key, tail in itertools.product(
            [
                "access_token",
                "password",
                "db.access_token",
                "svc/password",
                "myaccess_token",
                "PASSWORD",
                "dG9rZW4",
                "realm",
                "abc.def",
            ],
            [
                "= next",
                "=next",
                "= &x=1",
                '=\"secret\"',
                '=\" secret\"',
                '=\"',
                '\" next',
                "' next",
                "=, next",
                "= ",
                '= "secret"',
                '= "secret" next',
                " = secret",
                " : secret",
                '\": \"secret\"}',
                "=;)",
                '=\\"val\\"',
                "=\u00a0\"val\"",
            ],
        )
    )
    # The escaped repr/JSON frames and the enclosing outer quotes no token-shape
    # grid above can spell, plus the concrete challenge/record framings the
    # guards were written for.
    out.extend(
        [
            '\\"Bearer dG9rZW4=\\"',
            "\\'Bearer dG9rZW4=\\'",
            '\\"Bearer ab1234\\"',
            '\'"Bearer dG9rZW4="\'',
            '"\\"Bearer dG9rZW4=\\""',
            r'\\"Bearer dG9rZW4=" next',
            r'\\"Bearer dG9rZW4=\""',
            "Bearer dG9rZW4=\" next",
            '"Bearer dG9rZW4=" next',
            "curl -H 'Bearer dG9rZW4=' https://x",
            '{"msg": "failed Bearer dG9rZW4="}',
            '{"msg": "failed Bearer dG9rZW4=" , "k": 1}',
            'WWW-Authenticate: Bearer realm="admin", error="invalid_token"',
            'Bearer realm=" admin"',
            'Bearer realm=""',
            '{"Bearer access_token": "secret123"}',
            '{"Bearer access_token ": "secret123"}',
            '{"Bearer Set-Cookie": "sid=secret123"}',
            '\\"Bearer access_token\\": \\"secret123\\"',
        ]
    )
    return out


# --- the needle-chain lane: K escaped DETAIL needles sharing one line ------------------
#
# The escaped pass's line state (line end, line start, trailing-ws start) is
# per-line, but its needles are not: a repr-flattened line can carry thousands
# of ``\\nDETAIL:`` needles, every one of which used to recompute that state
# from scratch — the superlinear scan the pass's line-state memo exists to
# prevent (the timing cell below pins the time side; these cells pin that the
# memo never moves a byte). The shapes, each hunting its own seam:
#
# * the K-chain: K needles on ONE line at growing K (every needle after the
#   first is a memo REUSE; the last needle is left alone as the pinned
#   no-terminator non-match, so the oracle's own lazy scan and the memoized
#   scan must agree on exactly which K-1 runs die);
# * the ws-run shape: the K-chain plus a 200k trailing-whitespace run, the
#   quote-candidate/trailing-ws interplay at scale (the run's start is the
#   one value the ws memo exists for — recomputed per needle before the fix,
#   carried once per line after);
# * the mixed chain: real-newline lines each carrying 16 escaped needles and
#   a ``')`` quote terminator, so the memo is reused within a line and
#   rebuilt across lines in the same scan;
# * the failed-needle interleave: needles that fail the DETAIL check (their
#   space run ends at the next needle's backslash) between successful ones,
#   all on one line — a failed needle must not touch the memo it sits inside.
_NEEDLE_CHAIN_UNIT = "\\nDETAIL:'x"


def _needle_chain_cases() -> list[str]:
    out = [_NEEDLE_CHAIN_UNIT * k for k in (1, 2, 17, 257, 4096)]
    out.append(_NEEDLE_CHAIN_UNIT * 3_200 + " " * 200_000)
    out.append(("E('a" + _NEEDLE_CHAIN_UNIT * 16 + "')\n") * 64)
    out.append("\\n  \\nDETAIL:x" * 512)
    return out


# --- the userinfo fail-chain lane: K anchors sharing one tail -----------------------
#
# In the repeated `a://u:` fail-chain, each authority scan stops at the next
# anchor's `/` (a hard terminator), so repeated anchors tile the input linearly
# instead of re-walking the shared tail (O(K*M) if the scan crossed `/`, versus
# <1ms linear here). Small-K shapes below join the per-PR differential corpus
# (parity); the full-K CPU cell is timing-lane (nightly/3.12 leg), not per-PR.
_USERINFO_FAIL_UNIT = "a://u:"


def _userinfo_fail_chain(k: int, m: int) -> str:
    return _USERINFO_FAIL_UNIT * k + "p" * m


def _userinfo_fail_cases() -> list[str]:
    return [
        _userinfo_fail_chain(8, 64),
        _userinfo_fail_chain(32, 256),
        # No-@ with whitespace terminator (fail at ws, not at end).
        _userinfo_fail_chain(16, 128) + " ",
        # Fail with a trailing @ that still cannot match (empty password
        # after the last colon is not a mask; earlier anchors stop at `/`).
        _userinfo_fail_chain(16, 128) + "@",
        # Adversarial `@` flood inside one authority component.
        "a://u:" + "@" * 256 + "host/db",
        "a://u:" + "@a" * 128 + "/db",
        # Repeated bare origins sharing one trailing email field: `&` stops
        # each bare-origin authority before the next field so the trailing
        # email `@` is never swallowed, while the `/` inside each `://`
        # bounds repeated scans linearly.
        "url=https://x&" * 64 + "email=ada@example.test",
        # Repeated ported origins sharing one trailing email field: the
        # canonical-port boundary ends each authority at its glued field, so
        # the trailing `@` is never swallowed and the `/` inside each `://`
        # bounds repeated scans linearly.
        "url=https://x:8080&" * 64 + "email=ada@example.test",
        # A long key run with no `=`: the right-context scan walks it once and
        # rejects, keeping the fail-closed whole mask without a second pass.
        "url=https://x:8080&" + "k" * 20_000 + "@example.test",
        # The same run with its `=`: the boundary arms, so the field stays
        # intact and the scan is still linear.
        "url=https://x:8080&" + "k" * 20_000 + "=v&email=ada@example.test",
    ]


_CORPUS_CASES: list[str] = (
    _CORPUS
    + _userinfo_grid()
    + _userinfo_full_grid()
    + _authority_delimiter_grid()
    + _escaped_grid()
    + _param_grid()
    + _bare_auth_grid()
    + _bare_bearer_grid()
    + _needle_chain_cases()
    + _userinfo_fail_cases()
    + [scrub_corpus(1024), scrub_corpus(100 * 1024), scrub_corpus(1024 * 1024)]
)

#: Coverage pins for the collapsed loops below. Batching a lane's whole case
#: list into one pytest item is what keeps collection cheap, but it also means
#: pytest's collected-item count no longer proves that no case was dropped, so
#: each loop asserts its executed total against the count this file had when
#: every vector was its own item.
_CORPUS_CASE_COUNT = 15_326
_RULE_LANE_COUNT = 39  # 15,326 x 39 = 597,714 (lane, text) pairs
_SWEEP_TEXT_COUNT = 67_200
_QUOTE_SWEEP_TEXT_COUNT = 635
_OAUTH_ESCAPE_SWEEP_TEXT_COUNT = 29_524


def _case_label(lane: str, case: int, text: str) -> str:
    """A one-line case identifier for a collapsed loop's failure message: the
    lane, the case index and a bounded preview of the input."""
    return f"lane={lane} case-{case} len={len(text)} text={_preview_text(text)!r}"


class TestCorpusDifferential:
    def test_one_round_failures_retain_the_collapsed_case_identity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Batching must not hide which vector failed the inner one-round check."""

        class WrongRound:
            def scrub(self, text: str) -> str:
                return "wrong"

        monkeypatch.setattr(sys.modules[__name__], "_one_round", lambda rule: WrongRound())
        with pytest.raises(AssertionError) as miss:
            self.test_tors_matches_the_chain("pg_detail_lines", ["pg_detail_lines"])
        message = str(miss.value)
        assert _case_label("pg_detail_lines", 0, _CORPUS_CASES[0]) in message
        assert "wrong" in message
        assert "duplicate key" in message

    def test_one_round_failures_bound_large_input_previews(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A one-round mismatch on a large vector must keep its failure message bounded."""

        class WrongRound:
            def scrub(self, text: str) -> str:
                return "wrong"

        large_text = "DETAIL:" + "x" * 10_000
        monkeypatch.setattr(sys.modules[__name__], "_one_round", lambda rule: WrongRound())
        with pytest.raises(AssertionError) as miss:
            _assert_one_round_parity(large_text, ["pg_detail_lines"])
        message = str(miss.value)
        assert large_text not in message
        assert len(message) < 1_000
        assert "..." in message

    def test_digit_led_slack_final_section_matches_the_secret_oracle(self) -> None:
        # The final alnum class consumes digits too: a digit run not
        # followed by a dash rewinds into that final run rather than
        # refusing the whole token.
        text = "xoxb-1-23"
        assert tors.scrub_log_text(text, ["secret_tokens"]) == "***"
        assert reference_scrub_log_text(text, ["secret_tokens"]) == "***"

    @pytest.mark.parametrize(("lane", "rules"), RULE_LANES, ids=[lane for lane, _ in RULE_LANES])
    def test_tors_matches_the_chain(self, lane: str, rules: list[str] | None) -> None:
        # One item per lane over the whole case list instead of one item per
        # (lane, text) pair. The loop covers every pair, the executed-count pin
        # at its end proves the coverage, and `_case_label` names the case a
        # failure came from.
        assert len(RULE_LANES) == _RULE_LANE_COUNT, (
            f"expected {_RULE_LANE_COUNT} rule lanes, found {len(RULE_LANES)}"
        )
        non_strict_auth_lanes = {
            "full",
            "auth_headers",
            "auth+jwt",
            "auth+cookie",
            "auth+bare_bearer",
        }
        executed = 0
        for case, text in enumerate(_CORPUS_CASES):
            unknown_scheme_case = text.startswith(
                ("Authorization: Digest ", "Authorization: AWS4-HMAC-SHA256 ")
            )
            ambiguous_escaped_case = text.startswith(
                r'body="{\"Authorization\": \"tok1234567890123 '
            )
            if ambiguous_escaped_case and (
                lane in non_strict_auth_lanes or lane == "auth_headers_extended"
            ):
                label = _case_label(lane, case, text)
                got = tors.scrub_log_text(text, rules)
                assert got == r'body="{\"Authorization\": \"***', label
                assert "tok1234567890123" not in got, label
                assert tors.scrub_log_text(got, rules) == got, label
                assert tors.scrub_log_text(got, ["auth_headers_strict"]) == (
                    tors.scrub_log_text(text, ["auth_headers_strict"])
                ), label
            elif unknown_scheme_case and lane in non_strict_auth_lanes:
                label = _case_label(lane, case, text)
                got = tors.scrub_log_text(text, rules)
                assert got == tors.scrub_log_text(text, ["auth_headers_extended"]), label
                for marker in ("Mufasa", "deadbeef", "fe5f1024", "AKIA", "MD5", "bob"):
                    assert marker not in got, f"{label} got={_preview_text(got)!r}"
                assert tors.scrub_log_text(got, rules) == got, label
                assert tors.scrub_log_text(got, ["auth_headers_strict"]) == (
                    tors.scrub_log_text(text, ["auth_headers_strict"])
                ), label
            else:
                assert tors.scrub_log_text(text, rules) == reference_scrub_log_text(
                    text, rules
                ), _case_label(lane, case, text)
                try:
                    _assert_one_round_parity(text, rules)
                except AssertionError as miss:
                    raise AssertionError(f"{_case_label(lane, case, text)}\n{miss}") from miss
            executed += 1
        assert executed == _CORPUS_CASE_COUNT, (
            f"expected {_CORPUS_CASE_COUNT} corpus cases, executed {executed}"
        )

    def test_empty_rules_lane_is_the_identity(self) -> None:
        for text in _CORPUS:
            assert tors.scrub_log_text(text, []) == text


# --- hypothesis lanes: four alphabets, each hunting its own divergence class ----------

_ASCII_ALPHABET = st.text(
    alphabet="ab018:?&@/=.-+'\"x \t\r\n\\<>{}(),;[]",
    max_size=48,
)
_UNICODE_EDGE_ALPHABET = st.text(
    alphabet=("a:?&@/=up5_-.\\n'\u093e\u00e9\u4e94\u2167\u24b6\u00a0\x1c\x1d\u2028"),
    max_size=48,
)
_DETAIL_PIECES = st.lists(
    st.sampled_from(
        [
            "\\n",
            "\\r\\n",
            "\\r",
            "DETAIL:",
            "DETAIL",
            " ",
            "\t",
            "|",
            "+",
            "| ",
            "+ ",
            "'",
            "')",
            "x",
            "\n",
            "HINT:",
            '"',
            ")",
            "pg://u:",
            "a://u:p@h",
            "?password=v",
            "?api_key=v",
            "?sig=v",
            "E('",
            # secret-token pieces (the unified secret pass's shapes and its glue
            # class): a firing token, its near-miss extensions, a token's
            # own output spelling (a fixed point), and the chars that select
            # the hyphen or blocked mid-token boundary arm.
            _AWS_ID,
            _AWS_ID + "X",
            "X" + _AWS_ID,
            "xoxb-1-2-abc123",
            f"whsec_{'a' * 23}-x",
            _STRIPE_LIVE,
            _GH_TOKEN,
            "0123456789abcdef0123456789abcdef01234567",
            "0123456789abcdef0123456789abcdef012345678",
            "AKIA~3aa8d1d0bb1a",
            "-",
            "_",
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----END RSA PRIVATE KEY-----",
        ]
    ),
    min_size=0,
    max_size=24,
)
_BARE_BEARER_PIECES = st.lists(
    st.sampled_from(
        [
            "Authorization: ",
            '"Authorization": "',
            "Bearer",
            "bearer",
            "BEARER",
            "Bearer ",
            "Bearer\t",
            "Bearer\n",
            "baby",
            "ab1234",
            "ab123",
            "abc.def",
            "abcde=",
            "abCdef",
            "secretword",
            "status-secret",
            "co-signer",
            "-abcdefg",
            "abcdefg-",
            "ab--cdefg",
            "123456",
            "dG9rZW4",
            "dG9rZW4=",
            "access_token",
            "password",
            "realm",
            '="',
            '": "',
            '= "',
            '" admin"',
            '\"',
            "\\'",
            '{"msg": "',
            '"}',
            "***",
            "=",
            ":",
            ": ",
            "!",
            "?",
            "#",
            "&",
            "|",
            "\\n",
            "\\r",
            "\\t",
            "x-api-key",
            "x-proxy_authorization",
            "http://",
            "8080",
            ",",
            "'",
            '"',
            ")",
            " ",
            "\t",
            "\n",
            "\u017f",
            "\u0130",
            "\u0131",
            "\u212a",
            "\u00a0",
            "\x1c",
            "\x1f",
            "\u2028",
            "\u093e",
        ]
    ),
    min_size=0,
    max_size=16,
)
_FULL_UNICODE = st.text(
    alphabet=st.characters(max_codepoint=0x10FFFF, exclude_categories=("Cs",)),
    max_size=48,
)
#: The canonical-port boundary's pieces: a scheme, a host form, a port spelling,
#: a delimiter, and a right context, so the differential actually spells the
#: port/host/key grammar instead of almost never forming one from single chars.
_AUTHORITY_PORT_PIECES = st.lists(
    st.sampled_from(
        [
            "https://",
            "a://",
            "postgres://",
            "example.test",
            "127.0.0.1",
            "localhost",
            "pg_primary",
            "user@",
            "token@",
            "u:p@",
            ":",
            "8080",
            "1",
            "65535",
            "0",
            "007",
            "08080",
            "65536",
            "99999",
            "&",
            ";",
            ",",
            "'",
            "(",
            ")",
            "email=",
            "k=",
            "_x=",
            "1=2",
            "=",
            "ada@example.test",
            "@host",
            "@h",
            "\\nDETAIL:x",
            "***",
            "%26",
        ]
    ),
    min_size=0,
    max_size=14,
)
_AUTH_EXTENDED_PIECES = st.lists(
    st.sampled_from(
        [
            "Authorization",
            "Proxy-Authorization",
            "authorization",
            "X-Authorization",
            "WWW-Authenticate",
            "Proxy-Authenticate",
            "Authentication-Info",
            ": ",
            "=",
            ' : "',
            '"',
            "'",
            '\\"',
            "\\'",
            '\\\\"',
            " ",
            "\t",
            "\n",
            "Bearer ",
            "Basic ",
            "Concealed ",
            "CustomScheme ",
            "Custom! ",
            "123 ",
            "~ ",
            "k1, ",
            "k1, k2",
            "token=secret",
            "msg=\"ok\"",
            "abcdef==",
            "YWJjZGVm== value",
            "Digest ",
            "DPoP ",
            "GNAP ",
            "HOBA ",
            "Negotiate ",
            "OAuth ",
            "PrivateToken ",
            "SCRAM-SHA-1 ",
            "SCRAM-SHA-256 ",
            "AWS4-HMAC-SHA256 ",
            "vapid ",
            "ApiKey ",
            "Token ",
            "NTLM ",
            "Hawk ",
            "Signature ",
            "Mutual ",
            "MUTUAL ",
            "dXNlcjpwYXNz",
            "abc==",
            "abcdefghijklmnop1234",
            "acct:secret123",
            "username=",
            "realm=",
            "Credential=AKIA/20130524/us-east-1/s3/aws4_request",
            "SignedHeaders=host;range",
            "Signature=abc",
            ", ",
            ";",
            "&",
            "|",
            "/",
            ")",
            "]",
            "}",
            ">",
            "Cookie: ",
            r"\t",
            " \"admin\"",
            "InvalidSignature",
            "PermissionDenied",
            "status=200",
            " db connection dropped",
            " api_\u212aey=hunter2",
            "***",
            "unable to authenticate",
            "\\",
            "\u00a0",
            "\u017f",
            "\u212a",
            "\u00e9",
            "\u093e",
        ]
    ),
    min_size=0,
    max_size=12,
)


@st.composite
def _auth_extended_texts(draw: st.DrawFn) -> str:
    """Structured generator for `auth_headers_extended` differential testing:
    combines assembled header/frame/scheme/value shapes (single-token,
    param-list, malformed-param, opaque, unknown scheme, and near-miss
    rejections) with a random piece-soup arm so accepting grammar branches
    execute reliably on every run alongside adversarial boundary noise."""
    mode = draw(
        st.sampled_from(
            [
                "known_token",
                "param_list",
                "malformed_param",
                "opaque",
                "unknown_scheme",
                "chained",
                "nested_anchors",
                "pieces",
            ]
        )
    )
    if mode == "pieces":
        return "".join(draw(_AUTH_EXTENDED_PIECES))

    def wrap_header(header: str, payload: str) -> str:
        frame = draw(
            st.sampled_from(
                [
                    "bare",
                    "eq_bare",
                    "quoted_d",
                    "quoted_s",
                    "escaped_d",
                    "escaped_s",
                    "wrapper_d",
                    "wrapper_s",
                    "wrapper_escaped_d",
                    "wrapper_escaped_s",
                    "wrapper_double_bs_d",
                ]
            )
        )
        lead = draw(st.sampled_from(["", " ", "curl -H ", '{"msg": "curl -H ', "Host: a\\r\\n"]))
        tail = draw(
            st.sampled_from(
                [
                    "",
                    " status=200",
                    ", status=200",
                    "; next=ok",
                    "&next=1",
                    ")",
                    "\nNext: ok",
                    r"\nHost: example",
                    ' https://api.example.com/v1", "status": 401}',
                ]
            )
        )
        if frame == "bare":
            return f"{lead}{header}: {payload}{tail}"
        if frame == "eq_bare":
            return f"{lead}{header}={payload}{tail}"
        if frame == "quoted_d":
            return f'{lead}"{header}": "{payload}"{tail}'
        if frame == "quoted_s":
            return f"{lead}'{header}': '{payload}'{tail}"
        if frame == "escaped_d":
            return f'{lead}\\"{header}\\": \\"{payload}\\"{tail}'
        if frame == "escaped_s":
            return f"{lead}\\'{header}\\': \\'{payload}\\'{tail}"
        if frame == "wrapper_d":
            return f'{lead}"{header}: {payload}"{tail}'
        if frame == "wrapper_s":
            return f"{lead}'{header}: {payload}'{tail}"
        if frame == "wrapper_escaped_d":
            return f'{lead}\\"{header}: {payload}\\"{tail}'
        if frame == "wrapper_escaped_s":
            return f"{lead}\\'{header}: {payload}\\'{tail}"
        return f'{lead}\\\\"{header}: {payload}"{tail}'

    def draw_header() -> str:
        return draw(
            st.sampled_from(
                [
                    "Authorization",
                    "Proxy-Authorization",
                    "authorization",
                    "PROXY-AUTHORIZATION",
                    "X-Authorization",
                    "WWW-Authenticate",
                    "Proxy-Authenticate",
                    "Authentication-Info",
                    "x-goog-api-key",
                    "x_goog_api_key",
                    "x-api-key",
                    "x_api_key",
                    "api-key",
                    "api_key",
                ]
            )
        )

    def draw_known_token() -> str:
        scheme = draw(st.sampled_from(AUTH_HEADER_SCHEMES))
        sep = draw(st.sampled_from([" ", "\t"]))
        val = draw(
            st.sampled_from(
                [
                    "dXNlcjpwYXNz",
                    "abc==",
                    "dXNlcjpwYXNz=)",
                    "abcdef123456",
                    "acct:secret123",
                    "Bearer ab1234",
                    "***",
                    "",
                ]
            )
        )
        return f"{scheme}{sep}{val}"

    def draw_param_list() -> str:
        scheme = draw(
            st.sampled_from(["Digest", "AWS4-HMAC-SHA256", "OAuth", "HOBA", "Hawk"])
        )
        params = draw(
            st.lists(
                st.sampled_from(
                    [
                        'realm="x"',
                        'username="Mufasa"',
                        r'username=\"Mufasa\"',
                        r'username=\"a\\\"b\"',
                        "algo=MD5",
                        "Credential=AKIA/20130524/us-east-1/s3/aws4_request",
                        "SignedHeaders=host;range",
                        "Signature=fe5f1024",
                        'response="deadbeef"',
                    ]
                ),
                min_size=1,
                max_size=3,
            )
        )
        return f"{scheme} " + ", ".join(params)

    def draw_malformed_param() -> str:
        scheme = draw(st.sampled_from(["Digest", "AWS4-HMAC-SHA256", "Basic", "Hawk"]))
        body = draw(
            st.sampled_from(
                [
                    'realm="x", username=, response="deadbeef"',
                    "Credential=AKIA1234567890/aws4_request, SignedHeaders=, Signature=fe5f1024",
                    'username=, response="deadbeef"',
                    "realm=\u00a0secret123456",
                    'realm="x", username=\u00a0secret123456',
                    'realm="x", , response="deadbeef"',
                    'realm="x", broken, response="deadbeef"',
                    'nonce=YWJj=, response="deadbeef"',
                    'username="unterminated, status=200',
                    r'username=\"abcdef", realm=\"x\"',
                ]
            )
        )
        return f"{scheme} {body}"

    def draw_opaque() -> str:
        return draw(
            st.sampled_from(
                [
                    "abcdefghijklmnop1234",
                    "a123456789012345",
                    "abcdefgh_ijklmnop",
                    "aBcDeFgHiJkLmNoP",
                    "abcd-efghijklmno",
                    "InvalidSignature",
                    "PermissionDenied",
                    "unable to authenticate",
                    "a12345678901234",
                    "1234567890123456",
                    "abcdefghijklmnop1234:suffix",
                ]
            )
        )

    def draw_unknown_scheme() -> str:
        scheme = draw(
            st.sampled_from(
                ["CustomScheme", "Signature", "opaque_tok", "Custom!", "123", "+", "~"]
            )
        )
        body = draw(
            st.sampled_from(
                [
                    "secret-value",
                    "dXNlcjpwYXNz==",
                    "abc==",
                    "abcdef== value",
                    "token=secret",
                    "token=secret status=200",
                    "k1, k2",
                    "k1, token=secret",
                    "k1, status=200 request_id=abc",
                    'k1, msg="ok"',
                    'k1,msg="ok"',
                    '"secret"',
                    '"a"secret',
                    ")secret",
                    "access_token=secret",
                    "|-----BEGIN RSA PRIVATE KEY-----",
                ]
            )
        )
        return f"{scheme} {body}"

    if mode == "nested_anchors":
        count = draw(st.integers(min_value=2, max_value=3))
        pieces = []
        for _ in range(count):
            header = draw(
                st.sampled_from(
                    [
                        "Authorization",
                        "Proxy-Authorization",
                        "x-api-key",
                        "access_token",
                        "Cookie",
                    ]
                )
            )
            delimiter = draw(st.sampled_from([": ", "="]))
            scheme = draw(st.sampled_from(["Bearer ", "Token ", "Basic ", ""]))
            value = draw(
                st.sampled_from(
                    [
                        "a",
                        "abc",
                        "token=secret",
                        '\"secret\"',
                        '\"\"secret',
                        "***",
                    ]
                )
            )
            pieces.append(f"{header}{delimiter}{scheme}{value}")
        separator = draw(
            st.sampled_from(
                [
                    " ",
                    ", ",
                    "; ",
                    " | ",
                    ") ",
                    ')"&\' ',
                    '}"&\' ',
                    ']"&\' ',
                    ')" /',
                ]
            )
        )
        tail = draw(
            st.sampled_from(["", " status=200", " token=secret", " SECRETMARK42"])
        )
        return f"Authorization: Bearer {separator.join(pieces)}{tail}"
    if mode == "known_token":
        return wrap_header(draw_header(), draw_known_token())
    if mode == "param_list":
        return wrap_header(draw_header(), draw_param_list())
    if mode == "malformed_param":
        return wrap_header(draw_header(), draw_malformed_param())
    if mode == "opaque":
        return wrap_header(draw_header(), draw_opaque())
    if mode == "unknown_scheme":
        return wrap_header(draw_header(), draw_unknown_scheme())

    joiner = draw(st.sampled_from(["\n", r"\n", " ", ", "]))
    first = wrap_header(draw_header(), draw_known_token())
    second = wrap_header(draw_header(), draw_param_list())
    return f"{first}{joiner}{second}"


_AUTH_HEADER_LANE_SETS: tuple[tuple[str, ...] | None, ...] = (
    ("auth_headers_extended",),
    ("auth_headers_strict",),
    ("auth_headers_extended", "auth_headers_strict"),
    ("api_key_headers",),
    ("auth_headers", "auth_headers_extended"),
    ("auth_headers", "bare_bearer", "auth_headers_extended"),
    ("auth_headers_extended", "jwt_tokens"),
    ("auth_headers", "cookie_headers"),
    ("auth_headers", "api_key_headers"),
    ("auth_headers", "oauth_tokens"),
    ("auth_headers_extended", "cookie_headers"),
    ("auth_headers_extended", "api_key_headers"),
    ("auth_headers", "auth_headers_strict", "cookie_headers", "api_key_headers", "oauth_tokens"),
    tuple(LOG_RULES_ALL),
    None,
)


#: The list-element shapes the `api_key_headers` comma classifier separates:
#: credentials, empty elements, base64 padding shapes, logfmt fields (glued,
#: spaced, and empty), already-redacted prefixes, header and PEM anchors,
#: closers, quoted suffixes, and non-OWS whitespace.
_API_KEY_LIST_ELEMENTS: st.SearchStrategy[str] = st.sampled_from(
    [
        "k1",
        "secret-token",
        "sk-live-1",
        "***",
        "github~0123456789ab",
        "AKIA~d46f248e6407",
        "openai~0123456789ab",
        "YWJjZGVm=",
        "YWJjZGVm==",
        "k2==",
        "id=1",
        "foo=",
        "status = 200",
        "status = ",
        "request_id=abc",
        "empty= next=1",
        "k2=pad",
        'msg="ok"',
        r'msg=\"ok\"',
        "k2",
        "",
        " ",
        "Cookie: sid=1",
        "Authorization: Bearer tok",
        "x-api-key: k2",
        "-----BEGIN PRIVATE KEY-----",
        ")",
        "]",
        "}",
        ">",
        '"k2"',
        "'k2'",
        r'\"k2\"',
        r"\'k2\'",
        r"\nk2",
        r"\tk2",
        "\u00a0k2",
        ";next=1",
    ]
)

#: The separators between list elements: compact and OWS commas (including
#: empty-element spellings), pre-comma OWS, and a non-list separator.
_API_KEY_LIST_SEPARATORS: st.SearchStrategy[str] = st.sampled_from(
    [",", ", ", ",  ", " ,", ",,", ", ,", ",\t", ", \t", "; ", " "]
)


@st.composite
def _api_key_list_texts(draw: st.DrawFn) -> str:
    """Structured generator for the `api_key_headers` comma-OWS differential:
    one of the six header spellings, in a bare, `=`-delimited, quoted, or
    wrapper-quoted frame, holding a comma-separated list of the element shapes
    the classifier must separate, inside a record that carries a trailing
    field. Element and separator order is free, so empty elements and
    pre-comma OWS appear in every position."""
    elements = draw(st.lists(_API_KEY_LIST_ELEMENTS, min_size=1, max_size=4))
    parts: list[str] = []
    for index, element in enumerate(elements):
        if index:
            parts.append(draw(_API_KEY_LIST_SEPARATORS))
        parts.append(element)
    value = "".join(parts)
    header = draw(
        st.sampled_from(
            [
                "x-goog-api-key",
                "x_goog_api_key",
                "x-api-key",
                "X-API-KEY",
                "x_api_key",
                "api-key",
                "api_key",
            ]
        )
    )
    frame = draw(st.sampled_from(["bare", "eq", "quoted", "wrapper"]))
    tail = draw(
        st.sampled_from(
            [
                "",
                " request_id=abc",
                "&next=1",
                "\nNext: ok",
                r"\nHost: example",
                ' ", "status": 401}',
                ")",
                " ;next=1",
            ]
        )
    )
    if frame == "quoted":
        return f'{header}: "{value}"{tail}'
    if frame == "wrapper":
        return f"curl -H '{header}: {value}'{tail}"
    if frame == "eq":
        return f"{header}={value}{tail}"
    lead = draw(st.sampled_from(["", "curl -H ", '{"msg": "']))
    return f"{lead}{header}: {value}{tail}"


_NESTED_SCHEME_MARKER = "SECRETMARK44"


@st.composite
def _nested_scheme_credential_texts(draw: st.DrawFn) -> str:
    """Valid-owner nested headers and punctuated nested known schemes with a
    marker confined to unambiguous credential positions."""
    mode = draw(st.sampled_from(["nested_owner", "punctuated_scheme"]))
    if mode == "nested_owner":
        owner = draw(
            st.sampled_from(
                [
                    f"Cookie: sid={_NESTED_SCHEME_MARKER}",
                    f"access_token={_NESTED_SCHEME_MARKER}",
                    f"x-api-key: {_NESTED_SCHEME_MARKER}",
                ]
            )
        )
        scheme = draw(st.sampled_from(["Bearer", "Token", "Basic"]))
        return f"Authorization: {scheme} {owner}"
    header = draw(
        st.sampled_from(
            ["Authorization", "Proxy-Authorization", "proxy_authorization"]
        )
    )
    delimiter = draw(st.sampled_from([": ", "="]))
    outer_scheme = draw(st.sampled_from(["Bearer", "Token", "Basic"]))
    prefix = draw(
        st.sampled_from(
            [
                ",",
                ";",
                ")",
                "/",
                "|",
                "(",
                ",,",
                "abc,",
                "abc)",
                "foo;",
                "foo/",
                "abc,def,",
            ]
        )
    )
    inner_scheme = draw(
        st.sampled_from(["Bearer", "Token", "Basic", "Ba\u017fic", "Digest", "ApiKey"])
    )
    credential = draw(
        st.sampled_from([f"token={_NESTED_SCHEME_MARKER}", _NESTED_SCHEME_MARKER])
    )
    tail = draw(st.sampled_from(["", " status=200"]))
    return (
        f"{header}{delimiter}{outer_scheme} {prefix}{inner_scheme} "
        f"{credential}{tail}"
    )


class TestHypothesisDifferential:
    @given(_ASCII_ALPHABET)
    @settings(max_examples=250, deadline=None)
    def test_ascii_structural_alphabet_every_lane(self, text: str) -> None:
        assert tors.scrub_log_text(text) == reference_scrub_log_text(text)
        for rules in (
            ["pg_detail_lines"],
            ["uri_userinfo"],
            ["uri_userinfo_full"],
            ["uri_userinfo_passwordless"],
            ["uri_userinfo", "uri_userinfo_passwordless"],
            ["uri_query_creds"],
            ["uri_query_creds_extended"],
            ["uri_query_creds_bare"],
        ):
            assert tors.scrub_log_text(text, rules) == reference_scrub_log_text(text, rules)
            _assert_one_round_parity(text, rules)

    @given(_UNICODE_EDGE_ALPHABET)
    @settings(max_examples=250, deadline=None)
    def test_unicode_edge_alphabet_every_lane(self, text: str) -> None:
        # The alphabet carries the two classification seams where Rust std
        # and CPython re disagree: Other_Alphabetic marks (U+093E, U+24B6)
        # that Python's `\w` rejects (the `\b` before a scheme), and the
        # U+001C..U+001F file separators that Python's `\s` accepts (the
        # username/password/value classes) — plus NBSP, U+2028, CJK
        # numerals (Numeric_Type letters: word chars under both), and Nl.
        assert tors.scrub_log_text(text) == reference_scrub_log_text(text)
        for rules in (
            ["pg_detail_lines"],
            ["uri_userinfo"],
            ["uri_userinfo_full"],
            ["uri_query_creds"],
            ["uri_query_creds_extended"],
        ):
            assert tors.scrub_log_text(text, rules) == reference_scrub_log_text(text, rules)
            _assert_one_round_parity(text, rules)

    @given(_DETAIL_PIECES)
    @settings(max_examples=250, deadline=None)
    def test_detail_piece_composite_alphabet(self, pieces: list[str]) -> None:
        # Pieces, not chars: random chars almost never spell `DETAIL:`, so
        # the escaped-pass's lazy-scan/lookahead machinery and the
        # userinfo/DETAIL boundary need inputs assembled from the real shapes
        # (escaped separators, ExceptionGroup gutters, quote closers, real
        # newlines, HINT lines, DSNs).
        text = "".join(pieces)
        assert tors.scrub_log_text(text) == reference_scrub_log_text(text)
        for rules in (
            ["pg_detail_lines"],
            ["uri_userinfo"],
            ["uri_userinfo_full"],
            ["uri_userinfo", "pg_detail_lines"],
            ["uri_userinfo_full", "pg_detail_lines"],
        ):
            assert tors.scrub_log_text(text, rules) == reference_scrub_log_text(text, rules)
            _assert_one_round_parity(text, rules)

    @example(pieces=["\\'", "Authorization: "])
    @example(pieces=["Authorization: ", "Bearer", "\\t", '"Authorization": "'])
    @example(pieces=['"Authorization": "', "Bearer", "Bearer ", '"Authorization": "'])
    @example(
        pieces=[
            '"Authorization": "',
            '"Authorization": "',
            "Bearer",
            "Bearer ",
            '"Authorization": "',
        ]
    )
    @given(_BARE_BEARER_PIECES)
    @settings(max_examples=250, deadline=None)
    def test_bare_bearer_piece_composite_alphabet(self, pieces: list[str]) -> None:
        # Pieces, not chars: the bare-Bearer grammar needs a scheme, a
        # separator, and a token run in sequence, and the divergence class is
        # the shape/boundary decision at each candidate, so the inputs are
        # assembled from the real shapes (both shape lanes, their near misses,
        # the boundary candidates, and the non-consuming rejection runs).
        text = "".join(pieces)
        changed_pin = "Authorization: CustomScheme token=SECRETMARK42"
        for pin_rules in (("auth_headers", "bare_bearer"), None):
            _assert_changed_auth_lane_pin(
                changed_pin,
                pin_rules,
                "Authorization: CustomScheme ***",
                [(28, 46)],
                ("SECRETMARK42",),
            )
        for rules in (
            ["bare_bearer"],
            ["bare_bearer_strict"],
            ["bare_bearer", "bare_bearer_strict"],
            ["auth_headers", "bare_bearer"],
            ["bare_bearer", "jwt_tokens"],
        ):
            got = tors.scrub_log_text(text, rules)
            reference_output = reference_scrub_log_text(text, rules)
            unknown_auth = _has_new_non_strict_auth_behavior(text, rules)
            changed_lane = (
                unknown_auth and _selection_has_changed_non_strict_auth_lane(rules)
            )
            # The changed non-strict lane intentionally differs from the legacy
            # oracle; unchanged selections keep full parity and one-round proof.
            if changed_lane:
                if got != reference_output:
                    assert "***" in got, (
                        f"rules={rules} text={_preview_text(text)!r} got={_preview_text(got)!r}"
                    )
                    spans = _span_intervals(text, tuple(rules))
                    assert spans, (
                        f"rules={rules} text={_preview_text(text)!r} reported no spans"
                    )
                if rules == ["auth_headers", "bare_bearer"]:
                    assert _span_intervals(text, tuple(rules)), (
                        f"rules={rules} text={_preview_text(text)!r} reported no spans"
                    )
                    strict_rules = ["auth_headers_strict", "bare_bearer"]
                    assert _mask_cover_is_monotonic(
                        text, tuple(rules), tuple(strict_rules)
                    ), f"rules={rules} text={_preview_text(text)!r}"
            else:
                assert got == reference_output, (
                    f"rules={rules} text={_preview_text(text)!r} got={_preview_text(got)!r}"
                )
                _assert_one_round_parity(text, rules)
            assert tors.scrub_log_text(got, rules) == got, (
                f"rules={rules} text={_preview_text(text)!r} got={_preview_text(got)!r}"
            )
        default_got = tors.scrub_log_text(text)
        default_reference = reference_scrub_log_text(text)
        changed_default = (
            _has_new_non_strict_auth_behavior(text, None)
            and _selection_has_changed_non_strict_auth_lane(None)
        )
        if changed_default:
            if default_got != default_reference:
                assert "***" in default_got, (
                    f"default text={_preview_text(text)!r} got={_preview_text(default_got)!r}"
                )
                assert _span_intervals(text, None), (
                    f"default text={_preview_text(text)!r} reported no spans"
                )
        else:
            assert default_got == default_reference
        assert tors.scrub_log_text(default_got) == default_got, (
            f"default text={_preview_text(text)!r} got={_preview_text(default_got)!r}"
        )

    def test_unknown_scheme_quoted_frame_regressions(self) -> None:
        canary_shapes = [
            '"Authorization": ""Authorization": "BearerBearer "Authorization": "SECRETALPHA123"',
            '"Authorization": ""Authorization": "CustomScheme "Authorization": "SECRETALPHA123"',
        ]
        for text in canary_shapes:
            for rules in (["auth_headers"], ["auth_headers", "bare_bearer"], None):
                got = tors.scrub_log_text(text, rules)
                assert "SECRETALPHA123" not in got, (rules, text, got)
                assert got == reference_scrub_log_text(text, rules), (rules, text, got)
            # Standalone extended keeps these malformed frame shapes unchanged.
            assert tors.scrub_log_text(text, ["auth_headers_extended"]) == text
            assert reference_scrub_log_text(text, ["auth_headers_extended"]) == text
        empty_quoted = [
            ('"Authorization": ""Authorization": "BearerBearer "', '"Authorization": ***"'),
            ('"Authorization": ""Authorization": "CustomScheme "', '"Authorization": ***"'),
        ]
        for text, want in empty_quoted:
            for rules in (["auth_headers"], ["auth_headers", "bare_bearer"], None):
                assert tors.scrub_log_text(text, rules) == want, (rules, text)
        false_positive = '"Authorization": "BearerBearer "Authorization": "'
        for rules in (["auth_headers", "bare_bearer"], None):
            assert not _has_new_non_strict_auth_behavior(false_positive, rules)
            assert tors.scrub_log_text(false_positive, rules) == reference_scrub_log_text(
                false_positive, rules
            )
        changed_control = 'Authorization: ""Authorization": "CustomScheme tok123"'
        for rules in (["auth_headers", "bare_bearer"], None):
            assert _has_new_non_strict_auth_behavior(changed_control, rules)
        assert (
            tors.scrub_log_text(changed_control, ["auth_headers"])
            == 'Authorization: ""Authorization": "CustomScheme ***"'
        )

    @example(text="x-api-key: k1, k2 request_id=abc")
    @example(text="x-api-key: k1,, request_id=abc")
    @example(text="x-api-key: ***, , k2")
    @example(text="x-api-key: ***, , request_id=abc")
    @example(text="x-api-key: ,")
    @example(text="x-api-key: , , request_id=abc")
    @example(text="x-api-key: k1,\u00a0k2")
    @example(text="x-api-key: k1, YWJjZGVm== request_id=abc")
    @example(text='x-api-key: k1, status = 200')
    @example(
        text='x-goog-api-key=k1,Authorization: Bearer tok ", "status": 401}'
    )
    @example(
        text="x-goog-api-key: k1,k1,Authorization: Bearer tok, ,id=1"
    )
    @example(text='x-goog-api-key: k1,k1; "k2","k2"')
    @given(_api_key_list_texts())
    @settings(max_examples=250, deadline=None)
    def test_api_key_comma_ows_list_piece_composite_alphabet(self, text: str) -> None:
        # The comma-OWS list classifier is this lane's own grammar, so its
        # accepting, empty-element, padding-shaped, and fail-closed branches run
        # against the oracle in one lane alone, on the strict header lane whose
        # value walk it must leave byte-identical, and beside the lanes that
        # share its anchors (`cookie_headers`, the published `"all"` preset).
        for rules in (
            ["api_key_headers"],
            ["auth_headers_strict"],
            ["api_key_headers", "auth_headers_strict"],
            ["cookie_headers", "api_key_headers"],
            LOG_RULES_ALL,
        ):
            masked = tors.scrub_log_text(text, rules)
            assert masked == reference_scrub_log_text(text, rules), (
                f"rules={rules} text={_preview_text(text)!r}"
            )
            assert tors.scrub_log_text(masked, rules) == masked, (
                f"rules={rules} text={_preview_text(text)!r}"
            )
            _assert_one_round_parity(text, rules)
        assert tors.scrub_log_text(text) == reference_scrub_log_text(text)

    @given(_FULL_UNICODE)
    @settings(max_examples=200, deadline=None)
    def test_full_unicode_alphabet(self, text: str) -> None:
        assert tors.scrub_log_text(text) == reference_scrub_log_text(text)

    @given(_AUTHORITY_PORT_PIECES)
    @settings(max_examples=250, deadline=None)
    def test_authority_port_piece_composite_alphabet(self, pieces: list[str]) -> None:
        # Pieces, not chars: the canonical-port boundary needs a scheme, a host,
        # a port, a delimiter, and a `key=` in sequence, and the divergence
        # class is the per-branch decision at the authority's first colon.
        text = "".join(pieces)
        for rules in (
            ["uri_userinfo"],
            ["uri_userinfo_full"],
            ["uri_userinfo_passwordless"],
            ["uri_userinfo", "uri_userinfo_passwordless"],
            ["uri_userinfo", "uri_userinfo_full"],
            ["uri_userinfo", "uri_userinfo_full", "uri_userinfo_passwordless"],
        ):
            assert tors.scrub_log_text(text, rules) == reference_scrub_log_text(
                text, rules
            ), f"rules={rules} text={_preview_text(text)!r}"
            _assert_one_round_parity(text, rules)
        assert tors.scrub_log_text(text) == reference_scrub_log_text(text)
        assert tors.scrub_log_text(text, LOG_RULES_ALL) == reference_scrub_log_text(
            text, LOG_RULES_ALL
        )

    @example(text="Authorization: Basic dXNlcjpwYXNz")
    @example(text='Authorization: Digest realm="x", response="abc"')
    @example(text='Authorization: Digest realm="x", username=, response="deadbeef"')
    @example(text='Authorization: Digest username=, response="deadbeef"')
    @example(text="Authorization: Digest realm=\u00a0secret123456")
    @example(text="Authorization: abcdefghijklmnop1234")
    @example(
        text=(
            r'{"msg": "curl -H \"Authorization: Bearer abcdef\" '
            r'https://api.example.com/v1", "status": 401}'
        )
    )
    @example(text="Authorization: InvalidSignature")
    @example(text="Authorization: ***\u00a0secret")
    @example(text="Authorization: tok\\\u00e9more")
    @example(text='Authorization: Signature id="abc",mac="SECRETMARKER123"')
    @example(text='Authorization: Signature id="unclosed,mac="SECRET')
    @example(text="Authorization: Hawk mac=SECRETMARKER123")
    @example(text="Authorization: Hawk status=500")
    @example(text="Authorization: Bearer Bearer 1234567890")
    @example(text="Authorization: Bearer *** secretmaterial")
    @example(text="Authorization: Bearer super-secret-jwt db connection dropped")
    @example(text="authorization=Bearer super-secret-jwt db prose&next=1")
    @example(text=r'Authorization: Bearer \"secret\" db prose')
    @example(text='Authorization: Bearer "" db prose')
    @example(text=r'Authorization: Bearer \"\" db prose')
    @example(text=r'Authorization: Bearer Token \"\" db prose')
    @example(text="Authorization: Bearer Token")
    @example(text=r"Authorization: Bearer Token \nNext: ok")
    @example(text=r"Authorization: Bearer Token \rNext: ok")
    @example(text="Authorization: Bearer Token \"")
    @example(text='Authorization: Bearer ""secret')
    @example(text=r'Authorization: Bearer \"\"secret')
    @example(text='Authorization: Bearer """secret')
    @example(text='Authorization: Bearer "public""secret')
    @example(text=r'Authorization: Bearer \"public\"\"secret')
    @example(text='Authorization: Bearer "secret")secret')
    @example(text='Authorization: Bearer ", "next": "secretmaterial')
    @example(text='Authorization: Bearer ", "next": "safe"secretmaterial')
    @example(text=r'Authorization: Bearer \", \"next\": \"secretmaterial')
    @example(text='Authorization: Bearer ", "next": "safe"')
    @example(text=r'Authorization: Bearer \", \"next\": \"safe\"')
    @example(text='Authorization: Bearer ") "secret')
    @example(text='Authorization: Bearer Token ") "secret')
    @example(text=r'Authorization: Bearer \") \"secret')
    @example(text='Authorization: Bearer "secret",secret')
    @example(text=r'Authorization: Bearer \"secret\")secret')
    @example(text='Authorization: Bearer Token ""secret')
    @example(text=r'Authorization: Bearer Token \"\"secret')
    @example(text='{"Authorization": "Bearer *** secret"}')
    @example(text=r'{\"msg\": \"failed Authorization: Bearer \", \"next\": 1}')
    @example(text='Authorization: Hawk id="abc", mac="secret" db connection dropped')
    @example(text="Authorization: Digest response=deadbeef db connection dropped")
    @example(text='Authorization: Bearer "secret" db prose')
    @example(text=r'Authorization: Bearer "secret")\nNext: ok')
    @example(text=r'Authorization: Bearer "secret")\tAuthorization: Bearer abcdef')
    @example(text=r'Authorization: Bearer "secret")|Authorization: Bearer abcdef')
    @example(text='Authorization: Bearer ":secret" db prose')
    @example(text='Authorization: Bearer Token ":secret" db prose')
    @example(text='Authorization: Bearer "; " db prose')
    @example(text='Authorization: Bearer "unclosed secret')
    @example(text='Authorization: Bearer " status=secret')
    @example(text='Authorization: Bearer "})secret')
    @example(text='Authorization: Bearer "&secret')
    @example(text='Authorization: Bearer Token "})secret')
    @example(text=r'Authorization: Bearer \""secret')
    @example(text='Authorization: Bearer "secret"glued status=500')
    @example(text=r'Authorization: Bearer \"secret"glued')
    @example(text='Authorization: Bearer "secret\'glued')
    @example(text="Authorization: Bearer Token status=500")
    @example(text="Authorization: Bearer Token Bearer: abcdef")
    @example(text="Authorization: Bearer ) secret1 secret2")
    @example(text="Authorization: Bearer ,hunter2secret")
    @example(text="Authorization: Bearer Token ,hunter2secret")
    @example(text="Authorization: Bearer abcdef123456,hunter2secret")
    @example(text="Authorization: Bearer Token abcdef123456,hunter2secret")
    @example(text="Authorization: Bearer abcdef123456,mac=secret")
    @example(text="Authorization: Bearer abcdef123456;mac=secret")
    @example(text="Authorization: Hawk abcdef123456,hunter2secret")
    @example(text="Authorization: Bearer abcdef123456)hunter2secret")
    @example(text="Authorization: Bearer abcdef123456]hunter2secret")
    @example(text='Authorization: Bearer abcdef123456"secret')
    @example(text=r"Authorization: Bearer abcdef123456\secret")
    @example(text='Authorization: Bearer "secret",mac=secret')
    @example(text='Authorization: Bearer "secret";mac=secret')
    @example(text="Authorization: Bearer abcdef123456, mac=secret")
    @example(text="Authorization: Bearer abcdef123456,Cookie: sid=secret")
    @example(text="(Authorization: Bearer abcdef123456)")
    @example(text="Authorization: Bearer ***,hunter2secret")
    @example(text="Authorization: Bearer ***, next=1")
    @example(text="Authorization=Bearer abcdef123456,hunter2secret&next=1")
    @example(text="Authorization=Bearer abcdef123456)hunter2secret&next=1")
    @example(text="Authorization=Bearer ***&next=1")
    @example(text='{"msg":"failed Authorization: Bearer abcdef123456","level":"INFO","code":500}')
    @example(text='{"msg": "failed Authorization: Bearer abcdef123456,hunter2secret"}')
    @example(text="Authorization: Bearer github~abc1234def56 db prose")
    @example(text='Authorization: Bearer "secret"&tenant=acme')
    @example(text="Authorization: Bearer tok&tenant=acme")
    @example(text="Authorization: Bearer ***&db=1")
    @example(text="Authorization: Bearer )secret&tenant=acme")
    @example(text='Authorization: Bearer "unclosed&tenant=acme')
    @example(text='Authorization=Bearer "secret"&tenant=acme')
    @example(text='Authorization=Bearer "unclosed&tenant=acme')
    @example(text='Authorization: Bearer "secret"|Cookie: sid=secret')
    @example(text='Authorization: Bearer "secret"&Cookie: sid=secret')
    @example(text="Authorization: Bearer Token |Cookie: sid=secret")
    @example(text=r"Authorization: Bearer abcdef123456\tsecretmaterial")
    @example(text=r'Authorization: Bearer "abc"\tsecretmaterial')
    @example(text=r"Authorization: Bearer abcdef123456\tCookie: sid=secret")
    @example(text=r'Authorization: Bearer "abc"\tCookie: sid=secret')
    @example(text="Authorization: CustomScheme k1, k2")
    @example(text="Authorization: CustomScheme k1, token=secret")
    @example(text="Authorization: CustomScheme k1, status=200 request_id=abc")
    @example(text='Authorization: CustomScheme k1,msg="ok"')
    @example(text="Authorization: CustomScheme token=secret status=200")
    @example(text="Authorization: CustomScheme dXNlcjpwYXNz==")
    @example(text="Authorization: CustomScheme abc== (invalid)")
    @example(text="Authorization: ) abc==")
    @example(text="Authorization: &abc==")
    @example(text='Authorization: Bearer "unclosed abc==')
    @example(text="Authorization: Bearer abcdef123456)abc==")
    @example(text="Authorization: *** abc==")
    @example(text="x-api-key: prefix abc==")
    @example(text="x-api-key: *** abc==")
    @example(text="Authorization: opaque_tok, k2")
    @example(text="Authorization: ,,")
    @example(text="Error('failed Authorization: opaque_tok' status=200)")
    @example(text="Authorization=foo&bar token=secret")
    @example(text="Authorization: opaque_tok|-----BEGIN RSA PRIVATE KEY-----\nMIIB")
    @example(text="Authorization: opaque_tok x-api-key=k1 k2")
    @example(text="Authorization: CustomScheme access_token=secret")
    @example(text='Authorization: CustomScheme "a"secret')
    @example(text='Authorization: CustomScheme ""secret')
    @example(text='Authorization: CustomScheme ") "secret')
    @example(text='Authorization: CustomScheme """secret')
    @example(text='Authorization: CustomScheme "token=secret')
    @example(text='Authorization: CustomScheme "abc==')
    @example(text='Authorization: CustomScheme "a""secret')
    @example(text="Authorization: CustomScheme token=a)secret")
    @example(text='Authorization: CustomScheme token="a"&secret')
    @example(
        text=(
            '{"msg": "failed Authorization: CustomScheme \'a\'secret", '
            '"level": "INFO"}'
        )
    )
    @example(text="Authorization: Custom! abcdef")
    @example(text="Authorization: 123 abcdef")
    @example(text="Authorization: + abcdef")
    @example(text="Authorization: ~ abcdef")
    @example(text="Authorization: Bearer x-api-key: secret123")
    @example(text="Authorization: Bearer Cookie: sid=secret123")
    @example(text="Authorization: DPoP x-api-key: secret123")
    @example(text="Authorization: proxy_authorization : secret123")
    @example(text="Authorization: client_assertion = secret123")
    @example(text="(Authorization: Bearer abcdef123456)")
    @example(text="Authorization: Bearer ***Cookie: sid=secret123")
    @example(
        text=(
            "Authorization: Bearer tok/-----BEGIN PRIVATE KEY-----\n"
            "BODY\n-----END PRIVATE KEY-----"
        )
    )
    @example(
        text=(
            "Bearer abcdef123456/-----BEGIN PRIVATE KEY-----\n"
            "BODY\n-----END PRIVATE KEY-----"
        )
    )
    @example(
        text=(
            "Bearer abcdef123456==/-----BEGIN PRIVATE KEY-----\n"
            "BODY\n-----END PRIVATE KEY-----"
        )
    )
    @example(text="Authorization: opaqueéCookie: sid=secret123")
    @example(text="Bearer abcdef1234567890éAuthorization: Bearer opaque_tok")
    @example(
        text="Bearer abcdefghijklmnop1|X-Forwarded-Authorization: Bearer opaque_tok"
    )
    @example(text="Authorization: Bearer x-api-key=secret123, secret456")
    @example(
        text="Authorization: CustomScheme Bearer x-api-key=secret123, secret456"
    )
    @example(text="Authorization: Bearer \\cAuthor\u0131zation=Basic Basic secret123")
    @example(text='x-api-key: x\\cauthorization": Token Bearer secret123')
    @example(text='"Authorization: "Basic secret123')
    @example(text='x-api-key: "Authorization: "Basic secret123')
    @example(text='"Proxy-Authorization: "Basic secret123')
    @example(text='"proxy_authorization: "Basic secret123')
    @example(text='"Authorization= "Basic secret123')
    @example(text='\\"Authorization: \\"Basic secret123')
    @example(text="'Authorization: 'Basic secret123")
    @example(text=r'\"Authorization\": \"CustomScheme "secret"\"')
    @example(text='\\\\"Authorization: CustomScheme "secret""')
    @example(text="Authorization: Bearer X-Authorization: Basic secret123")
    @example(text="Authorization: Bearer Author\u0130zation: Basic secret123")
    @example(text="Authorization: Bearer Proxy-Authorization=Basic secret123")
    @example(
        text="Authorization: Bearer X-Very-Long-Custom-Prefix-Authorization: Basic secret123"
    )
    @example(text="Authorization: Digest  db connection droppedAuthorization")
    @given(_auth_extended_texts())
    @settings(max_examples=250, deadline=None)
    def test_header_lane_piece_composite_alphabet(self, text: str) -> None:
        # Structured header/frame/scheme/value composition plus a free piece
        # soup arm so every accepting grammar branch (single token, param list,
        # malformed param fail-closed, opaque run, all four frames) and near-
        # miss rejection executes reliably on every run. Inputs that cannot
        # reach the new non-strict arm keep the differential oracle; the new
        # behavior slice still proves one-round fixed points on every lane.
        changed_pin = "Authorization: CustomScheme token=SECRETMARK42"
        for pin_rules in _AUTH_HEADER_LANE_SETS:
            if pin_rules is None:
                pin_key = None
                pin_changed = _selection_has_changed_non_strict_auth_lane(None)
            else:
                pin_key = tuple(pin_rules)
                pin_changed = _selection_has_changed_non_strict_auth_lane(pin_rules)
            if not pin_changed:
                continue
            if pin_key is not None and "auth_headers_strict" in pin_key:
                want = "Authorization: ***"
                spans = [(15, 46)]
            else:
                want = "Authorization: CustomScheme ***"
                spans = [(28, 46)]
            _assert_changed_auth_lane_pin(
                changed_pin, pin_key, want, spans, ("SECRETMARK42",)
            )
        for rules in _AUTH_HEADER_LANE_SETS:
            if rules is None:
                got = tors.scrub_log_text(text)
                reference_output = reference_scrub_log_text(text)
                unknown_auth = _has_new_non_strict_auth_behavior(text, None)
                changed_lane = (
                    unknown_auth
                    and _selection_has_changed_non_strict_auth_lane(None)
                )
                if got != reference_output and not changed_lane:
                    changed_lane = (
                        _selection_enters_multi_round_changed_non_strict_auth_lane(None)
                        and _public_chain_has_new_non_strict_auth_behavior(text, None)
                    )
                if changed_lane:
                    if got != reference_output:
                        assert "***" in got, (
                            f"default text={_preview_text(text)!r} got={_preview_text(got)!r}"
                        )
                        assert _span_intervals(text, None), (
                            f"default text={_preview_text(text)!r} reported no spans"
                        )
                else:
                    assert got == reference_output, (
                        f"default text={_preview_text(text)!r} got={_preview_text(got)!r}"
                    )
                assert tors.scrub_log_text(got) == got, (
                    f"default text={_preview_text(text)!r} got={_preview_text(got)!r}"
                )
                continue
            selected = list(rules)
            got = tors.scrub_log_text(text, selected)
            reference_output = reference_scrub_log_text(text, selected)
            unknown_auth = _has_new_non_strict_auth_behavior(text, selected)
            changed_lane = (
                unknown_auth
                and _selection_has_changed_non_strict_auth_lane(selected)
            )
            if got != reference_output and not changed_lane:
                changed_lane = (
                    _selection_enters_multi_round_changed_non_strict_auth_lane(selected)
                    and _public_chain_has_new_non_strict_auth_behavior(text, selected)
                )
            # The changed non-strict lane intentionally differs from the legacy
            # oracle; unchanged selections keep full parity and one-round proof.
            if changed_lane:
                if got != reference_output:
                    assert "***" in got, (
                        f"rules={rules} text={_preview_text(text)!r} got={_preview_text(got)!r}"
                    )
                    assert _span_intervals(text, tuple(selected)), (
                        f"rules={rules} text={_preview_text(text)!r} reported no spans"
                    )
            else:
                assert got == reference_output, (
                    f"rules={rules} text={_preview_text(text)!r} got={_preview_text(got)!r}"
                )
                _assert_one_round_parity(text, selected)
            assert tors.scrub_log_text(got, selected) == got, (
                f"rules={rules} text={_preview_text(text)!r} got={_preview_text(got)!r}"
            )

    def test_strict_inclusive_selections_never_take_the_multi_round_exemption(
        self,
    ) -> None:
        # Strict subsumes the non-strict auth lane, so no strict-inclusive
        # selection may arm the multi-round fallback that LOG_RULES_ALL reaches
        # on this probe.
        text = "X-Authorization: CustomScheme Bearer  CustomScheme k1, k2"
        for rules in (
            ("auth_headers", "auth_headers_strict"),
            ("auth_headers_extended", "auth_headers_strict"),
            ("auth_headers", "auth_headers_strict", "cookie_headers"),
            tuple(LOG_RULES_ALL),
            "all",
        ):
            selected = _normalized_rules(rules)
            assert "auth_headers_strict" in selected, rules
            assert not _selection_enters_multi_round_changed_non_strict_auth_lane(
                selected
            ), rules
        for rules in (tuple(LOG_RULES_ALL), "all"):
            selected = _normalized_rules(rules)
            assert _public_chain_has_new_non_strict_auth_behavior(text, selected), rules
            fallback_changed_lane = (
                _selection_enters_multi_round_changed_non_strict_auth_lane(selected)
                and _public_chain_has_new_non_strict_auth_behavior(text, selected)
            )
            assert not fallback_changed_lane, rules
        assert _selection_enters_multi_round_changed_non_strict_auth_lane(
            ("auth_headers",)
        )

    def test_unknown_scheme_monotonic_across_non_strict_and_strict_lanes(self) -> None:
        for text, want in (
            ("Authorization: SSWS tok123", "Authorization: SSWS ***"),
            (
                "Authorization: CustomScheme k1, k2",
                "Authorization: CustomScheme ***",
            ),
            (
                "Authorization: CustomScheme token=secret status=200",
                "Authorization: CustomScheme *** status=200",
            ),
            (
                'Authorization: CustomScheme "secret"',
                "Authorization: CustomScheme ***",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 tok123",
                "Authorization: AWS4-HMAC-SHA256 ***",
            ),
            (
                "Authorization: aws4-hmac-sha256 Credential=a, Signature=b",
                "Authorization: aws4-hmac-sha256 ***",
            ),
            ("Authorization: OAuth2 tok123", "Authorization: OAuth2 ***"),
            ("Authorization: X-Auth2 tok123", "Authorization: X-Auth2 ***"),
            (
                "Authorization: AbcdefGhijKlmnop status=200",
                "Authorization: ***",
            ),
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
                '{"authorization": ["AbcdefGhijKlmnop status=200"]}',
                '{"authorization": ["***"]}',
            ),
        ):
            for rules in (("auth_headers",), ("auth_headers", "auth_headers_extended")):
                got = tors.scrub_log_text(text, rules)
                assert got == want, (text, rules, got)
                for canary in ("tok123", "secret", "k1", "k2", "AbcdefGhijKlmnop"):
                    assert canary not in got, (text, rules, got)
            assert _mask_cover_is_monotonic(
                text, ("auth_headers",), ("auth_headers", "auth_headers_extended")
            ), text
            assert _mask_cover_is_monotonic(
                text,
                ("auth_headers", "auth_headers_extended"),
                ("auth_headers", "auth_headers_strict"),
            ), text
            assert _mask_cover_is_monotonic(
                text, ("auth_headers", "auth_headers_strict"), tuple(LOG_RULES_ALL)
            ), text

    @given(text=_nested_scheme_credential_texts())
    @settings(max_examples=200, deadline=None)
    def test_nested_scheme_credentials_mask_and_stay_a_fixed_point(
        self, text: str
    ) -> None:
        rules = list(LOG_RULES_ALL)
        got = tors.scrub_log_text(text, rules)
        assert got == reference_scrub_log_text(text, rules), (
            f"text={_preview_text(text)!r} got={_preview_text(got)!r}"
        )
        assert _NESTED_SCHEME_MARKER not in got, (
            f"text={_preview_text(text)!r} got={_preview_text(got)!r}"
        )
        assert tors.scrub_log_text(got, rules) == got, (
            f"text={_preview_text(text)!r} got={_preview_text(got)!r}"
        )

    @pytest.mark.parametrize(
        "suffix", ["\u034f", "\u2800"], ids=["default-ignorable", "blank-filler"]
    )
    def test_renderless_glued_suffix_matches_the_oracle(self, suffix: str) -> None:
        text = f'Authorization: "abc"{suffix}'
        rules = ["auth_headers_strict"]
        expected = f'Authorization: "***"{suffix}'

        assert tors.scrub_log_text(text, rules) == expected
        assert reference_scrub_log_text(text, rules) == expected


# --- active-owner anchor handoff structured property space ---------------------------

_ANCHOR_API_KEY_NAMES = (
    "x-goog-api-key",
    "x_goog_api_key",
    "x-api-key",
    "x_api_key",
    "api-key",
    "api_key",
)
_ANCHOR_OAUTH_NAMES = (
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
_ANCHOR_AUTH_NAMES = (
    "proxy-authorization",
    "proxy_authorization",
    "authorization",
)
_ANCHOR_TAILS = (
    "",
    " status=200",
    ", status=200",
    ", SECRETMARK43",
    ";SECRETMARK43",
    "; SECRETMARK43",
    "|SECRETMARK43",
    "&next=1",
    " SECRETMARK43",
    " refresh_token=SECRETMARK43",
    " Cookie: sid=SECRETMARK43",
    " access_token=SECRETMARK43",
)


@st.composite
def _anchor_handoff_case(draw: st.DrawFn) -> tuple[list[str], str, str, str, str, bool]:
    outer = draw(st.sampled_from(["api_key", "auth_strict"]))
    cookie_on, oauth_on, api_key_on, strict_on, auth_on = draw(
        st.tuples(*(st.booleans() for _ in range(5)))
    )
    rules: list[str] = []
    if cookie_on:
        rules.append("cookie_headers")
    if oauth_on:
        rules.append("oauth_tokens")
    if auth_on:
        rules.append("auth_headers")
    if strict_on:
        rules.append("auth_headers_strict")
    if api_key_on:
        rules.append("api_key_headers")
    if outer == "api_key" and "api_key_headers" not in rules:
        rules.append("api_key_headers")
    if outer == "auth_strict" and "auth_headers_strict" not in rules:
        rules.append("auth_headers_strict")

    family = draw(st.sampled_from(["api_key", "oauth", "cookie", "auth_strict"]))
    delimiter = ":" if family == "cookie" else draw(st.sampled_from([":", "="]))
    if family == "api_key":
        name = draw(st.sampled_from(_ANCHOR_API_KEY_NAMES))
        value = draw(
            st.sampled_from(
                [
                    "SECRETMARK42",
                    '"SECRETMARK42"',
                    "'SECRETMARK42'",
                    '\\"SECRETMARK42\\"',
                ]
            )
        )
    elif family == "oauth":
        name = draw(st.sampled_from(_ANCHOR_OAUTH_NAMES))
        value = draw(
            st.sampled_from(
                [
                    "SECRETMARK42",
                    '"SECRETMARK42"',
                    "'SECRETMARK42'",
                    '\\"SECRETMARK42\\"',
                ]
            )
        )
    elif family == "cookie":
        name = draw(st.sampled_from(["Cookie", "Set-Cookie"]))
        value = draw(
            st.sampled_from(
                [
                    "sid=SECRETMARK42",
                    '"sid=SECRETMARK42"',
                    "'sid=SECRETMARK42'",
                    '\\"sid=SECRETMARK42\\"',
                ]
            )
        )
    else:
        name = draw(st.sampled_from(_ANCHOR_AUTH_NAMES))
        value = draw(
            st.sampled_from(
                [
                    "SECRETMARK42",
                    "CustomScheme SECRETMARK42",
                    "Bearer SECRETMARK42",
                    '"SECRETMARK42"',
                    '\\"SECRETMARK42\\"',
                ]
            )
        )
    # A bare Cookie value owns the remainder of the record through EOL, so
    # `&next=1` is part of its value rather than a non-credential sibling.
    avoid_amp_tail = family == "cookie" and value.startswith("sid=")
    tails = tuple(tail for tail in _ANCHOR_TAILS if not (avoid_amp_tail and tail == "&next=1"))
    tail = draw(st.sampled_from(tails))
    inner = f"{name}{delimiter}{value}{tail}"
    outer_delimiter = draw(st.sampled_from([":", "="]))
    separator = ": " if outer_delimiter == ":" else "="
    outer_header = "x-api-key" if outer == "api_key" else "Authorization"
    outer_text = f"{outer_header}{separator}{inner}"
    shape = draw(st.sampled_from(["raw", "json", "repr"]))
    if shape == "raw":
        text = outer_text
    elif shape == "json":
        text = json.dumps({"msg": outer_text, "next": "safe"})
    else:
        text = repr({"payload": json.dumps({"msg": outer_text, "next": "safe"})})
    # A total owner's quoted value or known-scheme token ends at its own
    # boundary, so prose after that boundary is not credential material.
    quoted_value = value.startswith(('"', "'", "\\")) or value.startswith("Bearer ")
    preserves_tail = family in ("api_key", "auth_strict") and quoted_value
    return rules, outer_text, text, shape, tail, not preserves_tail


class TestActiveOwnerAnchorHandoffProperties:
    @given(case=_anchor_handoff_case())
    @settings(max_examples=250, deadline=None)
    def test_anchor_handoff_property_keeps_secrets_absent_and_frames_intact(
        self, case: tuple[list[str], str, str, str, str, bool]
    ) -> None:
        rules, _outer_text, text, shape, tail, tail_expect_absent = case
        got = tors.scrub_log_text(text, rules)
        assert got == reference_scrub_log_text(text, rules), (
            f"rules={rules} shape={shape} text={_preview_text(text)!r}"
        )
        assert "SECRETMARK42" not in got, (
            f"rules={rules} shape={shape} text={_preview_text(text)!r} "
            f"got={_preview_text(got)!r}"
        )
        if tail_expect_absent:
            assert "SECRETMARK43" not in got, (
                f"rules={rules} shape={shape} text={_preview_text(text)!r} "
                f"got={_preview_text(got)!r}"
            )
        assert tors.scrub_log_text(got, rules) == got
        _assert_one_round_parity(text, rules)
        # The legacy `auth_headers` lane's `:` frame owns a non-query `&`
        # through EOL by contract (`Authorization: Bearer abc&def`), while the
        # other lanes preserve the following `&next=1` field.
        if tail == "&next=1" and shape == "raw" and "auth_headers" not in rules:
            assert "&next=1" in got, (
                f"rules={rules} text={_preview_text(text)!r} got={_preview_text(got)!r}"
            )
        if shape == "json":
            parsed = json.loads(got)
            assert parsed["next"] == "safe"
        elif shape == "repr":
            outer = ast.literal_eval(got)
            parsed = json.loads(outer["payload"])
            assert parsed["next"] == "safe"

    def test_api_key_delegated_legacy_unknown_scheme_preserves_clean_amp_tail(
        self,
    ) -> None:
        rules = ("auth_headers", "api_key_headers")
        for text, want in (
            (
                "x-api-key: proxy-authorization:CustomScheme SECRETMARK42&next=1",
                "x-api-key: ***&next=1",
            ),
            (
                "x-api-key=proxy-authorization:CustomScheme SECRETMARK42&next=1",
                "x-api-key=***&next=1",
            ),
        ):
            assert tors.scrub_log_text(text, rules) == want
            assert reference_scrub_log_text(text, rules) == want
            assert reference_scrub_log_text_once(text, rules) == want
            assert tors.scrub_log_text(want, rules) == want


# --- punctuation-led bracket grammar structured matrix -------------------------------

_BRACKET_PREFIXES = (
    "(",
    "[",
    "[(a), (",
    "[(Authorization: Bearer secret), (",
    "[tag] ",
    'err="[" ',
    r'{"msg": "err=\"[\" ',
    "path=/a/[b ",
    "if a < b, ",
    "note=(prose, ",
    "log=[warn; ",
)
_BRACKET_ROLES = (
    ("auth", "Authorization: ", "auth_headers_strict"),
    ("proxy", "Proxy-Authorization: ", "auth_headers_strict"),
    ("api_key", "x-api-key: ", "api_key_headers"),
    ("bearer", "Authorization: Bearer ", "auth_headers_strict"),
    ("custom", "Authorization: CustomScheme ", "auth_headers_strict"),
)
_BRACKET_SEAMS = (",", ";")
_BRACKET_AMP_COUNTS = (0, 1, 2, 3)
_BRACKET_EMPTY_QUOTES = ("", '""', "''", '\\"\\"', "\\'\\'")
_BRACKET_WRAPPERS = ("plain", "json", "repr", "repr_solo", "raw_array")
_BRACKET_WRAPPER_SHAPES = {
    "json": "raw",
    "repr": "repr",
    "repr_solo": "repr_solo",
    "raw_array": "raw_array",
}
_BRACKET_MARKER = "SECRETMARK42"


def _encode_bracket_wrapper(payload: str, wrapper: str) -> str:
    if wrapper == "plain":
        return payload
    return _serialize_container(payload, _BRACKET_WRAPPER_SHAPES[wrapper])


@functools.cache
def _bracket_lane(rule: str) -> tors.CompiledRedactor:
    return tors.CompiledRedactor([tors.Rule.builtin("lane", f"log:{rule}")])


def _assert_compiled_bracket_lane(rule: str, text: str, got: str) -> None:
    redactor = _bracket_lane(rule)
    assert redactor.scrub(text) == got
    assert redactor.scrub(got) == got
    spans = redactor.find_spans(text)
    report = redactor.scrub_report(text)
    assert report["text"] == got
    assert report["spans"] == spans
    previous_end = 0
    cursor = 0
    rebuilt: list[str] = []
    for span in spans:
        start, end = span["start"], span["end"]
        assert 0 <= start < end <= len(text)
        assert start >= previous_end
        previous_end = end
        rebuilt.append(text[cursor:start])
        rebuilt.append("***")
        cursor = end
    rebuilt.append(text[cursor:])
    assert "".join(rebuilt) == got
    assert redactor.find_spans(got) == []


def _assert_bracket_matrix_case(
    prefix: str,
    role_name: str,
    rule: str,
    header: str,
    seam: str,
    amp_count: int,
    empty_quote: str,
    wrapper: str,
) -> None:
    label = (
        f"role={role_name} seam={seam!r} amp={amp_count} "
        f"quote={empty_quote!r} wrapper={wrapper} prefix={prefix!r}"
    )
    payload = (
        f"{prefix}{header}{seam}{'&' * amp_count}{empty_quote}"
        f"mac={_BRACKET_MARKER}"
    )
    text = _encode_bracket_wrapper(payload, wrapper)
    rules = [rule]
    got = tors.scrub_log_text(text, rules)
    assert got == reference_scrub_log_text(text, rules), (
        f"{label} text={_preview_text(text)!r} got={_preview_text(got)!r}"
    )
    assert tors.scrub_log_text(got, rules) == got, label
    _assert_one_round_parity(text, rules)
    if wrapper != "plain":
        _assert_serializer_sibling(got, _BRACKET_WRAPPER_SHAPES[wrapper])
    semicolon_ampersand_residual = (
        seam == ";" and amp_count == 1 and empty_quote == ""
    )
    if wrapper == "plain" and prefix in ("[(a), (", "[tag] "):
        assert got.startswith(prefix), (label, got)
    if semicolon_ampersand_residual:
        assert got.count(_BRACKET_MARKER) == 1, label
        assert f"***&mac={_BRACKET_MARKER}" in got, label
    else:
        assert _BRACKET_MARKER not in got, label
    assert "***" in got, label
    _assert_compiled_bracket_lane(rule, text, got)


class TestBracketGrammarMatrix:
    def test_structured_bracket_matrix_keeps_secrets_absent_and_frames_intact(
        self,
    ) -> None:
        executed = 0
        for prefix in _BRACKET_PREFIXES:
            for role_name, header, rule in _BRACKET_ROLES:
                for seam in _BRACKET_SEAMS:
                    for amp_count in _BRACKET_AMP_COUNTS:
                        for empty_quote in _BRACKET_EMPTY_QUOTES:
                            for wrapper in _BRACKET_WRAPPERS:
                                _assert_bracket_matrix_case(
                                    prefix,
                                    role_name,
                                    rule,
                                    header,
                                    seam,
                                    amp_count,
                                    empty_quote,
                                    wrapper,
                                )
                                executed += 1
        assert executed == (
            len(_BRACKET_PREFIXES)
            * len(_BRACKET_ROLES)
            * len(_BRACKET_SEAMS)
            * len(_BRACKET_AMP_COUNTS)
            * len(_BRACKET_EMPTY_QUOTES)
            * len(_BRACKET_WRAPPERS)
        )

    def test_clean_bracket_prefixes_survive_independently_of_oracle(self) -> None:
        cases = (
            (
                "[(a), (Authorization: )] status=200",
                "[(a), (Authorization: )] status=200",
            ),
            (
                "[(a), (Authorization: ) mac=SECRETMARK42",
                "[(a), (Authorization: ) mac=SECRETMARK42",
            ),
            ("[(a), (Authorization: ]) mac=SECRETMARK42", "[(a), (Authorization: ***"),
            ("[tag] Authorization: ) mac=SECRETMARK42", "[tag] Authorization: ***"),
            ("[tag] Proxy-Authorization: ] mac=SECRETMARK42", "[tag] Proxy-Authorization: ***"),
            ("[tag] Authorization: Bearer , SECRETMARK42", "[tag] Authorization: Bearer ***"),
        )
        for text, expected in cases:
            got = tors.scrub_log_text(text, ["auth_headers_strict"])
            assert got == expected, (text, got)
            assert tors.scrub_log_text(got, ["auth_headers_strict"]) == got, text
            assert reference_scrub_log_text(text, ["auth_headers_strict"]) == expected

    def test_empty_quote_bare_tails_keep_secrets_absent_across_wrappers(self) -> None:
        for prefix in ("", "("):
            for role_name, header, rule in _BRACKET_ROLES:
                for closer in ")]}>":
                    for empty_quote in _BRACKET_EMPTY_QUOTES[1:]:
                        for wrapper in _BRACKET_WRAPPERS:
                            payload = (
                                f"{prefix}{header}{closer} {empty_quote} "
                                f"{_BRACKET_MARKER}"
                            )
                            text = _encode_bracket_wrapper(payload, wrapper)
                            rules = [rule]
                            got = tors.scrub_log_text(text, rules)
                            label = (
                                f"role={role_name} closer={closer!r} "
                                f"quote={empty_quote!r} wrapper={wrapper} "
                                f"prefix={prefix!r}"
                            )
                            assert got == reference_scrub_log_text(text, rules), label
                            assert _BRACKET_MARKER not in got, (
                                label,
                                text,
                                got,
                                _bracket_lane(rule).find_spans(text),
                            )
                            assert tors.scrub_log_text(got, rules) == got, label
                            _assert_one_round_parity(text, rules)
                            if wrapper != "plain":
                                _assert_serializer_sibling(
                                    got, _BRACKET_WRAPPER_SHAPES[wrapper]
                                )
                            _assert_compiled_bracket_lane(rule, text, got)

        empty_quote = _BRACKET_EMPTY_QUOTES[3]
        for wrapper in _BRACKET_WRAPPERS:
            payload = (
                f"Authorization: CustomScheme {empty_quote}{empty_quote} "
                f"{_BRACKET_MARKER}"
            )
            text = _encode_bracket_wrapper(payload, wrapper)
            rules = ["auth_headers_strict"]
            got = tors.scrub_log_text(text, rules)
            assert got == reference_scrub_log_text(text, rules), (text, got)
            assert _BRACKET_MARKER not in got, (text, got)
            assert tors.scrub_log_text(got, rules) == got
            _assert_one_round_parity(text, rules)
            if wrapper != "plain":
                _assert_serializer_sibling(got, _BRACKET_WRAPPER_SHAPES[wrapper])
            _assert_compiled_bracket_lane("auth_headers_strict", text, got)

    def test_nonempty_unknown_scheme_quoted_list_elements_fail_closed(self) -> None:
        for template in (
            'Authorization: CustomScheme k1, "k2" {marker}',
            'authorization=CustomScheme k1, "k2" {marker}&status=500',
            'Authorization: CustomScheme k1, "{marker}" extra',
            'Authorization: CustomScheme k1, "" {marker}',
            'Authorization: CustomScheme k1, x "k2" {marker}',
            'Authorization: CustomScheme k1, x "k2" y {marker}&status=200',
            r'Authorization: CustomScheme k1, \\"k2\\" {marker}',
            'Authorization: CustomScheme k1, "k2", {marker}',
            r'Authorization: CustomScheme k1, \"k2\", {marker}',
        ):
            payload = template.format(marker=_BRACKET_MARKER)
            for wrapper in _BRACKET_WRAPPERS:
                text = _encode_bracket_wrapper(payload, wrapper)
                rules = ["auth_headers_strict"]
                got = tors.scrub_log_text(text, rules)
                label = (payload, wrapper)
                assert got == reference_scrub_log_text(text, rules), label
                assert _BRACKET_MARKER not in got, (label, text, got)
                assert tors.scrub_log_text(got, rules) == got, label
                _assert_one_round_parity(text, rules)
                if wrapper != "plain":
                    _assert_serializer_sibling(got, _BRACKET_WRAPPER_SHAPES[wrapper])
                _assert_compiled_bracket_lane("auth_headers_strict", text, got)


# --- serializer-wrapped container sweep ----------------------------------------------

_SERIALIZER_SHAPES = ("raw", "repr", "repr_solo", "raw_array", "nested")
_SERIALIZER_PUNCTUATION = (
    ")",
    "]",
    "}",
    ">",
    "&",
    ";",
    "'",
    '"',
    "\\",
    "{",
    "[",
    ",",
    "=",
    ":",
    "|",
    " ",
)
_SERIALIZER_FAMILIES: tuple[tuple[str, str, object], ...] = (
    (
        "auth_custom",
        "auth_headers_strict",
        lambda inner, tail: f'Authorization: CustomScheme token="{inner}"{tail}',
    ),
    (
        "auth_digest",
        "auth_headers_strict",
        lambda inner, tail: f'Authorization: Digest username="alice", response="{inner}"{tail}',
    ),
    ("api_key", "api_key_headers", lambda inner, tail: f'x-api-key: "{inner}"{tail}'),
    ("cookie", "cookie_headers", lambda inner, tail: f'Cookie: sid="{inner}"{tail}'),
    ("oauth", "oauth_tokens", lambda inner, tail: f'access_token="{inner}"{tail}'),
)


def _serializer_structured_texts() -> list[tuple[str, str, str]]:
    cases: list[tuple[str, str, str]] = []
    for family_name, lane, build in _SERIALIZER_FAMILIES:
        for run in range(0, 19):
            value = build("raw-secret" + "\\" * run, "")
            for shape in _SERIALIZER_SHAPES:
                cases.append((family_name, lane, _serialize_container(value, shape)))
        for punct in _SERIALIZER_PUNCTUATION:
            value = build("raw-secret" + punct * 2, punct)
            for shape in _SERIALIZER_SHAPES:
                cases.append((family_name, lane, _serialize_container(value, shape)))
        for inner in (
            "",
            "\\u00e9raw-secret",
            "\\\\u00e9raw-secret",
            "\\\\u0022raw-secret",
            "\\\"raw-secret",
            "a\\\\\\\"raw-secret",
        ):
            value = build(inner, "")
            for shape in _SERIALIZER_SHAPES:
                cases.append((family_name, lane, _serialize_container(value, shape)))
    for family_name, lane, value in (
        (
            "auth_custom",
            "auth_headers_strict",
            'Authorization: CustomScheme token="raw-secret',
        ),
        (
            "auth_digest",
            "auth_headers_strict",
            'Authorization: Digest username="alice", response="raw-secret',
        ),
        ("api_key", "api_key_headers", 'x-api-key: token="raw-secret'),
        ("cookie", "cookie_headers", 'Cookie: sid="raw-secret'),
        ("oauth", "oauth_tokens", 'access_token="raw-secret'),
    ):
        for shape in _SERIALIZER_SHAPES:
            cases.append((family_name, lane, _serialize_container(value, shape)))
    return cases


def _serializer_random_texts(seed: int = 1907, count: int = 96) -> list[tuple[str, str, str]]:
    rng = random.Random(seed)
    alphabet = _SERIALIZER_PUNCTUATION + ("a", "b", "x", "1")
    cases: list[tuple[str, str, str]] = []
    for _ in range(count):
        family_name, lane, build = _SERIALIZER_FAMILIES[rng.randrange(len(_SERIALIZER_FAMILIES))]
        body = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 7)))
        run = rng.randrange(0, 19)
        inner = "raw-secret" + body + "\\" * run
        tail = "".join(rng.choice(_SERIALIZER_PUNCTUATION) for _ in range(rng.randrange(0, 3)))
        shape = _SERIALIZER_SHAPES[rng.randrange(len(_SERIALIZER_SHAPES))]
        cases.append((family_name, lane, _serialize_container(build(inner, tail), shape)))
    return cases


class TestSerializerWrappedContainers:
    def test_structured_serializer_sweep_keeps_frames_and_siblings(self) -> None:
        executed = 0
        for family_name, lane, text in _serializer_structured_texts():
            got = tors.scrub_log_text(text, LOG_RULES_ALL)
            want = reference_scrub_log_text(text, LOG_RULES_ALL)
            assert got == want, (
                f"family={family_name} lane={lane} len={len(text)} "
                f"text={_preview_text(text)!r}"
            )
            assert "raw-secret" not in got, (
                f"lane={lane} text={_preview_text(text)!r} got={_preview_text(got)!r}"
            )
            assert tors.scrub_log_text(got, LOG_RULES_ALL) == got
            _assert_serializer_sibling(
                got, _shape_of(text), require_mask="raw-secret" in text
            )
            _assert_one_round_parity(text, [lane])
            executed += 1
        assert executed > 0

    def test_deep_sibling_key_lookup_stays_bounded_and_preserves_siblings(
        self,
    ) -> None:
        payload = {"hdr": "Authorization: CustomScheme raw-secret\\"}
        for index in range(1200):
            payload[f"k{index}"] = "v\\"
        payload["next"] = "safe"
        text = repr({"payload": json.dumps(payload)})
        got = tors.scrub_log_text(text, LOG_RULES_ALL)
        assert got == reference_scrub_log_text(text, LOG_RULES_ALL)
        assert "raw-secret" not in got
        assert tors.scrub_log_text(got, LOG_RULES_ALL) == got
        parsed = json.loads(ast.literal_eval(got)["payload"])
        assert parsed["next"] == "safe"
        assert parsed["hdr"] == "Authorization: ***"

    def test_seeded_random_serializer_sweep_is_stable_and_sibling_preserving(
        self,
    ) -> None:
        for _, lane, text in _serializer_random_texts():
            got = tors.scrub_log_text(text, LOG_RULES_ALL)
            want = reference_scrub_log_text(text, LOG_RULES_ALL)
            assert got == want, (
                f"lane={lane} len={len(text)} text={_preview_text(text)!r}"
            )
            assert "raw-secret" not in got, (
                f"lane={lane} text={_preview_text(text)!r} got={_preview_text(got)!r}"
            )
            assert tors.scrub_log_text(got, LOG_RULES_ALL) == got
            _assert_serializer_sibling(got, _shape_of(text))
            _assert_one_round_parity(text, [lane])

    @example(
        family=next(family for family in _SERIALIZER_FAMILIES if family[0] == "cookie"),
        run=1,
        punct="\\",
        shape="repr",
        inner="",
    )
    @example(
        family=next(family for family in _SERIALIZER_FAMILIES if family[0] == "cookie"),
        run=9,
        punct="\\",
        shape="repr_solo",
        inner=",",
    )
    @given(
        family=st.sampled_from(_SERIALIZER_FAMILIES),
        run=st.integers(min_value=0, max_value=18),
        punct=st.sampled_from(_SERIALIZER_PUNCTUATION),
        shape=st.sampled_from(_SERIALIZER_SHAPES),
        inner=st.text(
            alphabet="ab\\\"',=:&;|{}[]()<>/ ", max_size=6
        ),
    )
    @settings(max_examples=200, deadline=None)
    def test_serializer_wrapped_property_keeps_siblings_and_fixed_points(
        self,
        family: tuple[str, str, object],
        run: int,
        punct: str,
        shape: str,
        inner: str,
    ) -> None:
        family_name, lane, build = family
        value = build("raw-secret" + inner + "\\" * run, punct)
        text = _serialize_container(value, shape)
        got = tors.scrub_log_text(text, LOG_RULES_ALL)
        want = reference_scrub_log_text(text, LOG_RULES_ALL)
        assert got == want, (
            f"family={family_name} shape={shape} len={len(text)} "
            f"text={_preview_text(text)!r}"
        )
        assert "raw-secret" not in got, (
            f"family={family_name} shape={shape} text={_preview_text(text)!r} "
            f"got={_preview_text(got)!r}"
        )
        assert tors.scrub_log_text(got, LOG_RULES_ALL) == got
        _assert_serializer_sibling(got, shape)
        _assert_one_round_parity(text, [lane])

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
        ],
    )
    def test_plain_wrapped_and_repr_escaped_cookie_values_match_oracle_and_mask_whole(
        self, text: str, expected: str
    ) -> None:
        got = tors.scrub_log_text(text, ["cookie_headers"])
        want = reference_scrub_log_text(text, ["cookie_headers"])
        assert got == expected
        assert want == expected
        assert "secret123" not in got
        assert "extra=leak" not in got
        assert tors.scrub_log_text(got, ["cookie_headers"]) == got

    def test_api_key_header_masks_enclosing_json_closer_in_one_round(self) -> None:
        text = '{"hdr": "x-api-key: \\"raw-secret\\"><\\")", "next": "safe"}'
        expected = '{"hdr": "x-api-key: ***", "next": "safe"}'
        want = reference_scrub_log_text_once(text, ["api_key_headers"])
        assert want == expected
        assert _one_round("api_key_headers").scrub(text) == want
        assert tors.scrub_log_text(text, ["api_key_headers"]) == expected

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ('Cookie: theme="dark", session=SECRETVALUE', "Cookie: ***"),
            ('Cookie: a="1", b="SECRET", c=SECRET2', "Cookie: ***"),
            (
                'Cookie: prefs="v1", "opaque_cookie_val", session=SECRETVALUE',
                "Cookie: ***",
            ),
            (
                'Cookie: theme="dark", "user": "ada"',
                'Cookie: ***, "user": "ada"',
            ),
            (
                'Cookie: theme="dark"\r\nHost: example.com',
                "Cookie: ***\r\nHost: example.com",
            ),
            (r'Cookie: theme="a\\", session=SECRET', "Cookie: ***"),
            (
                'Cookie: theme="a\\\\"\r\nHost: example.com',
                "Cookie: ***\r\nHost: example.com",
            ),
            (
                '{"msg": "hdr Cookie: theme=\'dark\', session=SECRET", "user": "ada"}',
                '{"msg": "hdr Cookie: ***", "user": "ada"}',
            ),
            (
                '["req Cookie: theme=\'dark\'", "other"]',
                '["req Cookie: ***", "other"]',
            ),
            (
                '["req Cookie: name=O\'Brien", "other"]',
                '["req Cookie: ***", "other"]',
            ),
            (
                r'["hdr Cookie: sid=foo\\", "safe"]',
                r'["hdr Cookie: ***", "safe"]',
            ),
            (
                r'''{'payload': '{"msg": "hdr Cookie: theme=\\"dark\\", session=SECRET''',
                r'''{'payload': '{"msg": "hdr Cookie: ***''',
            ),
            ("Cookie: sid=abc')secret", "Cookie: ***"),
            ('Cookie: theme="dark")secret', "Cookie: ***"),
            (
                "Cookie: theme='a\", \"session=SECRETVALUE\"",
                "Cookie: ***",
            ),
            (
                'msg="x" Cookie: theme=\'a", "session=SECRETVALUE"',
                'msg="x" Cookie: ***',
            ),
            ('log(Cookie: theme="dark")', "log(Cookie: ***)"),
            ("Error('hdr Cookie: theme=\"dark\"')", "Error('hdr Cookie: ***')"),
            ('Cookie: "theme=dark", status=500', 'Cookie: "***", status=500'),
        ],
    )
    def test_comma_joined_quoted_cookie_values_match_oracle_and_mask_whole(
        self, text: str, expected: str
    ) -> None:
        got = tors.scrub_log_text(text, ["cookie_headers"])
        want = reference_scrub_log_text(text, ["cookie_headers"])

        assert got == expected
        assert want == expected
        assert "SECRET" not in got
        assert "opaque_cookie_val" not in got
        assert tors.scrub_log_text(got, ["cookie_headers"]) == got
        _assert_one_round_parity(text, ["cookie_headers"])

    @pytest.mark.parametrize("shape", ["raw", "repr", "repr_solo", "raw_array"])
    def test_comma_joined_quoted_cookie_values_preserve_serializer_siblings(
        self, shape: str
    ) -> None:
        text = _serialize_container(
            'hdr Cookie: theme="dark", session=SECRETVALUE', shape
        )

        got = tors.scrub_log_text(text, ["cookie_headers"])
        want = reference_scrub_log_text(text, ["cookie_headers"])

        assert got == want
        assert "SECRETVALUE" not in got
        _assert_serializer_sibling(got, shape)
        assert tors.scrub_log_text(got, ["cookie_headers"]) == got
        _assert_one_round_parity(text, ["cookie_headers"])

    @pytest.mark.parametrize(
        ("text", "rules", "expected", "secret"),
        [
            (
                r'[{"hdr": "access_token=\"ZK9SECRET\""}, 3]',
                LOG_RULES_ALL,
                r'[{"hdr": "access_token=\"***\""}, 3]',
                "ZK9SECRET",
            ),
            (
                r'["access_token=\"ZK9SECRET\"", "safe"]',
                LOG_RULES_ALL,
                r'["access_token=\"***\"", "safe"]',
                "ZK9SECRET",
            ),
            (
                r'["access_token=\"ZK9SECRET\"", {"next": "safe"}]',
                LOG_RULES_ALL,
                r'["access_token=\"***\"", {"next": "safe"}]',
                "ZK9SECRET",
            ),
            (
                r'[{"hdr": "Authorization: foo\\"}, true]',
                ["auth_headers_strict"],
                r'[{"hdr": "Authorization: ***"}, true]',
                "foo",
            ),
            (
                r'[{"hdr": "Authorization: foo\\"}, null]',
                ["auth_headers_strict"],
                r'[{"hdr": "Authorization: ***"}, null]',
                "foo",
            ),
            (
                r'[{"hdr": "Authorization: foo\\"}, []]',
                ["auth_headers_strict"],
                r'[{"hdr": "Authorization: ***"}, []]',
                "foo",
            ),
            (
                r'[{"hdr": "Authorization: foo\\"}, {}]',
                ["auth_headers_strict"],
                r'[{"hdr": "Authorization: ***"}, {}]',
                "foo",
            ),
            (
                r'["Authorization: foo\\", {"": null}]',
                ["auth_headers_strict"],
                r'["Authorization: ***", {"": null}]',
                "foo",
            ),
            (
                r'["Authorization: foo\\", {":": null}]',
                ["auth_headers_strict"],
                r'["Authorization: ***", {":": null}]',
                "foo",
            ),
            (
                repr({"payload": json.dumps(["Authorization: foo\\", {'"': None}])}),
                ["auth_headers_strict"],
                repr({"payload": json.dumps(["Authorization: ***", {'"': None}])}),
                "foo",
            ),
            (
                repr({"payload": json.dumps(["Authorization: foo\\", {'":': None}])}),
                ["auth_headers_strict"],
                repr({"payload": json.dumps(["Authorization: ***", {'":': None}])}),
                "foo",
            ),
            (
                repr(
                    {
                        "payload": json.dumps(
                            ["Authorization: foo\\", {"": '",', ",": None}]
                        )
                    }
                ),
                ["auth_headers_strict"],
                repr(
                    {
                        "payload": json.dumps(
                            ["Authorization: ***", {"": '",', ",": None}]
                        )
                    }
                ),
                "foo",
            ),
            (
                r'[{"hdr": "Authorization: foo\\"}, [["nested"]]]',
                ["auth_headers_strict"],
                r'[{"hdr": "Authorization: ***"}, [["nested"]]]',
                "foo",
            ),
            (
                r'["Authorization: foo\\", "safe"]',
                ["auth_headers_strict"],
                r'["Authorization: ***", "safe"]',
                "foo",
            ),
            (
                json.dumps({"payload": json.dumps(["Authorization: foo\\", "\\"])}),
                ["auth_headers_strict"],
                json.dumps({"payload": json.dumps(["Authorization: ***", "\\"])}),
                "foo",
            ),
            (
                r'["x-api-key: foo\\", "safe"]',
                ["api_key_headers"],
                r'["x-api-key: ***", "safe"]',
                "foo",
            ),
            (
                r'["Cookie: sid=foo\\", "safe"]',
                ["cookie_headers"],
                r'["Cookie: ***", "safe"]',
                "foo",
            ),
            (
                r'access_token="ZK9SECRET\\", "next"',
                ["oauth_tokens"],
                r'access_token="***", "next"',
                "ZK9SECRET",
            ),
        ],
    )
    def test_json_array_siblings_survive_across_quote_aware_lanes(
        self, text: str, rules: list[str] | tuple[str, ...], expected: str, secret: str
    ) -> None:
        got = tors.scrub_log_text(text, rules)
        want = reference_scrub_log_text(text, rules)
        assert got == expected
        assert want == expected
        assert secret not in got
        if text.startswith("["):
            assert json.loads(got) == json.loads(expected)
        assert tors.scrub_log_text(got, rules) == got

    @pytest.mark.parametrize("shape", ["raw", "nested", "repr"])
    @given(
        sibling=st.recursive(
            st.none()
            | st.booleans()
            | st.integers(min_value=-1_000_000, max_value=1_000_000)
            | st.floats(allow_nan=False, allow_infinity=False)
            | st.text(alphabet="ab\\\"',=:&;|{}[]()<>/ ", max_size=8),
            lambda children: st.lists(children, max_size=3)
            | st.dictionaries(
                st.text(alphabet="ab\\\"',=:&;|{}[]()<>/ ", max_size=5),
                children,
                max_size=3,
            ),
            max_leaves=8,
        )
    )
    @settings(max_examples=250, deadline=None)
    def test_valid_json_array_siblings_survive_nested_container_property(
        self, sibling: object, shape: str
    ) -> None:
        def encode(header: str) -> str:
            array = json.dumps([header, sibling])
            if shape == "raw":
                return array
            if shape == "nested":
                return json.dumps({"payload": array})
            return repr({"payload": array})

        text = encode("Authorization: SECRETMARK42\\")
        rules = ["auth_headers_strict"]

        got = tors.scrub_log_text(text, rules)

        expected = encode("Authorization: ***")
        assert got == expected
        assert got == reference_scrub_log_text(text, rules)
        assert "SECRETMARK42" not in got
        if shape == "raw":
            parsed = json.loads(got)
        elif shape == "nested":
            parsed = json.loads(json.loads(got)["payload"])
        else:
            parsed = json.loads(ast.literal_eval(got)["payload"])
        assert parsed[0] == "Authorization: ***"
        assert parsed[1] == sibling
        assert tors.scrub_log_text(got, rules) == got

# --- structured quoted-list, quoted-cookie, and serialized-array properties ----------

_STRUCTURED_MARKER = "SECRETMARK42"
_QUOTED_LIST_HEADER_KINDS = ("api_key", "auth_strict")
_QUOTED_LIST_HEADERS = {
    "api_key": (
        "x-api-key",
        "x_api_key",
        "api-key",
        "api_key",
        "x-goog-api-key",
        "x_goog_api_key",
    ),
    "auth_strict": ("Authorization", "Proxy-Authorization", "proxy_authorization"),
}
_QUOTED_LIST_SHAPES = (
    "quoted_pair",
    "mixed_bare_quoted",
    "mixed_quoted_bare",
    "leading_space_quoted",
    "single_quoted_pair",
    "escaped_quoted",
    "glued_after_quote",
    "compact_quoted_pair",
    "trailing_logfmt",
    "astral_quoted",
)
_COOKIE_QUOTED_HEADERS = ("Cookie", "Set-Cookie")
_COOKIE_QUOTED_SHAPES = (
    "quoted_pair",
    "multiple_quoted",
    "opaque_quoted",
    "empty_quoted",
    "inner_quote_comma",
    "escaped_backslash",
    "unterminated_quoted",
)
_COOKIE_TAILS = {
    "none": "",
    "path_attribute": "; Path=/",
    "status_field": " status=200",
    "newline_host": "\r\nHost: example.com",
}
_STRUCTURED_WRAPPERS = ("plain", "json", "repr", "repr_solo", "raw_array")
_STRUCTURED_WRAPPER_SHAPES = {
    "json": "raw",
    "repr": "repr",
    "repr_solo": "repr_solo",
    "raw_array": "raw_array",
}
_SERIALIZED_ARRAY_HEADERS = {
    "cookie_headers": ("set-cookie", "cookie"),
    "api_key_headers": (
        "x-api-key",
        "x_api_key",
        "api-key",
        "api_key",
        "x-goog-api-key",
        "x_goog_api_key",
    ),
    "auth_headers": (
        "Authorization",
        "Proxy-Authorization",
        "proxy_authorization",
    ),
    "auth_headers_extended": (
        "Authorization",
        "Proxy-Authorization",
        "proxy_authorization",
    ),
    "auth_headers_strict": (
        "Authorization",
        "Proxy-Authorization",
        "proxy_authorization",
    ),
}
_SERIALIZED_ARRAY_LANES = tuple(_SERIALIZED_ARRAY_HEADERS)
_SERIALIZED_ARRAY_SHAPES = (
    "compact_json",
    "pretty_json_lf",
    "pretty_json_crlf",
    "depth1_json_string",
    "repr_json_string",
    "depth2_repr_json",
    "malformed_missing_closers",
)
_SERIALIZED_ARRAY_CONTENTS = (
    "credential_pair",
    "preserved_and_credential",
    "prose_and_credential",
    "primitives_and_credential",
    "nested_prose_header",
)


def _python_repr_string(text: str) -> str:
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _quoted_list_text(shape: str) -> str:
    marker = _STRUCTURED_MARKER
    if shape == "quoted_pair":
        return f'"{marker}", "other"'
    if shape == "mixed_bare_quoted":
        return f'k1, "{marker}"'
    if shape == "mixed_quoted_bare":
        return f'"a", {marker}'
    if shape == "leading_space_quoted":
        return f'k1, " {marker}"'
    if shape == "single_quoted_pair":
        return f"'a', '{marker}'"
    if shape == "escaped_quoted":
        return r'"a\"' + marker + r'\"", "b"'
    if shape == "glued_after_quote":
        return f'"a"{marker}'
    if shape == "compact_quoted_pair":
        return f'"a","{marker}"'
    if shape == "trailing_logfmt":
        return f'k1, "a", "{marker}", status=500'
    return f'"😀", "{marker}"'


def _cookie_quoted_text(shape: str) -> str:
    marker = _STRUCTURED_MARKER
    if shape == "quoted_pair":
        return f'theme="dark", session={marker}'
    if shape == "multiple_quoted":
        return f'a="1", b="{marker}", c=other'
    if shape == "opaque_quoted":
        return f'prefs="v1", "opaque_cookie", session={marker}'
    if shape == "empty_quoted":
        return f'a="", b={marker}'
    if shape == "inner_quote_comma":
        return f'a="foo\', bar", b={marker}'
    if shape == "escaped_backslash":
        return r'theme="a\\", session=' + marker
    return f'theme="unclosed, session={marker}'


def _structured_wrapper_text(payload: str, wrapper: str) -> str:
    if wrapper == "plain":
        return payload
    return _serialize_container(payload, _STRUCTURED_WRAPPER_SHAPES[wrapper])


def _serialized_array_elements(lane: str, content: str) -> list[str]:
    marker = _STRUCTURED_MARKER
    if lane == "cookie_headers":
        if content == "credential_pair":
            return [json.dumps(f"session={marker}; Path=/"), json.dumps("a=1")]
        if content == "preserved_and_credential":
            return [json.dumps("***"), json.dumps(f"session={marker}")]
        if content == "prose_and_credential":
            return [json.dumps("analytics"), json.dumps(f"session={marker}")]
        if content == "primitives_and_credential":
            return [
                "123",
                "null",
                "true",
                "false",
                json.dumps(f"session={marker}"),
            ]
        return [json.dumps(f"msg: Cookie: sid={marker}")]
    if lane == "api_key_headers":
        if content == "credential_pair":
            return [json.dumps(marker), json.dumps("other")]
        if content == "preserved_and_credential":
            return [json.dumps("***"), json.dumps(marker)]
        if content == "prose_and_credential":
            return [json.dumps("analytics"), json.dumps(marker)]
        if content == "primitives_and_credential":
            return ["123", "null", "true", "false", json.dumps(marker)]
        return [json.dumps(f"x-api-key: {marker}")]
    if content == "credential_pair":
        return [json.dumps(f"Bearer {marker}"), json.dumps("Bearer other")]
    if content == "preserved_and_credential":
        return [json.dumps("Bearer ***"), json.dumps(f"Bearer {marker}")]
    if content == "prose_and_credential":
        return [json.dumps("prose"), json.dumps(f"Bearer {marker}")]
    if content == "primitives_and_credential":
        return ["123", "null", "true", "false", json.dumps(f"Bearer {marker}")]
    return [json.dumps(f"msg: Authorization: Bearer {marker}")]


def _serialized_array_text(
    lane: str, shape: str, content: str, seed: int
) -> tuple[str, str]:
    headers = _SERIALIZED_ARRAY_HEADERS[lane]
    header = headers[seed % len(headers)]
    elements = _serialized_array_elements(lane, content)
    rendered = ", ".join(elements)
    compact = f'{{"{header}": [{rendered}], "user": "ada"}}'
    if shape == "compact_json":
        text = compact
    elif shape == "pretty_json_lf":
        text = json.dumps(json.loads(compact), indent=2)
    elif shape == "pretty_json_crlf":
        text = json.dumps(json.loads(compact), indent=2).replace("\n", "\r\n")
    elif shape == "depth1_json_string":
        text = json.dumps(compact)
    elif shape == "repr_json_string":
        text = _python_repr_string(compact)
    elif shape == "depth2_repr_json":
        text = "{'payload': " + _python_repr_string(compact) + "}"
    else:
        text = f'{{"{header}": [{rendered}'
    return text, header


def _assert_serialized_array_sibling(got: str, shape: str, header: str) -> None:
    if shape in ("compact_json", "pretty_json_lf", "pretty_json_crlf"):
        parsed = json.loads(got)
    elif shape == "depth1_json_string":
        parsed = json.loads(json.loads(got))
    elif shape == "repr_json_string":
        parsed = json.loads(ast.literal_eval(got))
    else:
        parsed = json.loads(ast.literal_eval(got)["payload"])
    assert parsed.get("user") == "ada", (shape, got)
    assert isinstance(parsed.get(header), list), (shape, header, got)


@functools.cache
def _structured_lane(builtin: str) -> tors.CompiledRedactor:
    return tors.CompiledRedactor([tors.Rule.builtin("lane", builtin)])


def _assert_structured_compiled(
    redactor: tors.CompiledRedactor,
    text: str,
    got: str,
    *,
    label: str,
    second_pass_clean: bool = True,
) -> None:
    assert redactor.scrub(text) == got, label
    assert redactor.scrub(got) == got, label
    spans = redactor.find_spans(text)
    report = redactor.scrub_report(text)
    assert report["text"] == got, label
    assert report["spans"] == spans, label
    previous_end = 0
    cursor = 0
    rebuilt: list[str] = []
    for span in spans:
        start, end = span["start"], span["end"]
        assert 0 <= start < end <= len(text), (label, span)
        assert start >= previous_end, (label, span)
        previous_end = end
        rebuilt.append(text[cursor:start])
        rebuilt.append("***")
        cursor = end
    rebuilt.append(text[cursor:])
    assert "".join(rebuilt) == got, label
    if second_pass_clean:
        assert redactor.find_spans(got) == [], (label, got)


@st.composite
def _quoted_list_case(draw: st.DrawFn) -> tuple[str, str, str, int]:
    return (
        draw(st.sampled_from(_QUOTED_LIST_HEADER_KINDS)),
        draw(st.sampled_from(_QUOTED_LIST_SHAPES)),
        draw(st.sampled_from(_STRUCTURED_WRAPPERS)),
        draw(st.integers(min_value=0, max_value=255)),
    )


@st.composite
def _cookie_quoted_case(draw: st.DrawFn) -> tuple[str, str, str, str, int]:
    return (
        draw(st.sampled_from(_COOKIE_QUOTED_HEADERS)),
        draw(st.sampled_from(_COOKIE_QUOTED_SHAPES)),
        draw(st.sampled_from(tuple(_COOKIE_TAILS))),
        draw(st.sampled_from(_STRUCTURED_WRAPPERS)),
        draw(st.integers(min_value=0, max_value=255)),
    )


@st.composite
def _serialized_array_case(draw: st.DrawFn) -> tuple[str, str, str, int]:
    return (
        draw(st.sampled_from(_SERIALIZED_ARRAY_LANES)),
        draw(st.sampled_from(_SERIALIZED_ARRAY_SHAPES)),
        draw(st.sampled_from(_SERIALIZED_ARRAY_CONTENTS)),
        draw(st.integers(min_value=0, max_value=255)),
    )


def _assert_quoted_list_structured(
    header_kind: str, shape: str, wrapper: str, seed: int
) -> None:
    headers = _QUOTED_LIST_HEADERS[header_kind]
    header = headers[seed % len(headers)]
    text = _structured_wrapper_text(f"{header}: {_quoted_list_text(shape)}", wrapper)
    lane = "api_key_headers" if header_kind == "api_key" else "auth_headers_strict"
    label = f"header={header_kind} shape={shape} wrapper={wrapper} seed={seed}"
    for rules, builtin in (([lane], f"log:{lane}"), ("all", "log:all")):
        got = tors.scrub_log_text(text, rules)
        assert got == reference_scrub_log_text(text, rules), label
        assert _STRUCTURED_MARKER not in got, (label, got)
        assert tors.scrub_log_text(got, rules) == got, label
        if wrapper != "plain":
            _assert_serializer_sibling(got, _STRUCTURED_WRAPPER_SHAPES[wrapper])
        _assert_structured_compiled(
            _structured_lane(builtin), text, got, label=label
        )


def _assert_cookie_quoted_structured(
    header: str, shape: str, tail: str, wrapper: str, seed: int
) -> None:
    payload = f"{header}: {_cookie_quoted_text(shape)}{_COOKIE_TAILS[tail]}"
    text = _structured_wrapper_text(payload, wrapper)
    label = f"header={header} shape={shape} tail={tail} wrapper={wrapper} seed={seed}"
    for rules, builtin in (
        (["cookie_headers"], "log:cookie_headers"),
        ("all", "log:all"),
    ):
        got = tors.scrub_log_text(text, rules)
        assert got == reference_scrub_log_text(text, rules), label
        assert _STRUCTURED_MARKER not in got, (label, got)
        assert tors.scrub_log_text(got, rules) == got, label
        if wrapper != "plain":
            _assert_serializer_sibling(got, _STRUCTURED_WRAPPER_SHAPES[wrapper])
        _assert_structured_compiled(
            _structured_lane(builtin), text, got, label=label
        )


def _assert_serialized_array_structured(
    lane: str, shape: str, content: str, seed: int
) -> None:
    text, header = _serialized_array_text(lane, shape, content, seed)
    label = f"lane={lane} shape={shape} content={content} seed={seed}"
    # The exact nested scalar Basic header prose shape keeps its documented
    # pre-existing deferral: the output is still a one-call fixed point, but
    # it is excluded from the blanket empty-second-pass assertion.
    nested_basic_prose_deferral = (
        lane == "auth_headers" and content == "nested_prose_header"
    )
    for rules, builtin in (([lane], f"log:{lane}"), ("all", "log:all")):
        got = tors.scrub_log_text(text, rules)
        assert got == reference_scrub_log_text(text, rules), label
        assert _STRUCTURED_MARKER not in got, (label, got)
        assert tors.scrub_log_text(got, rules) == got, label
        if shape != "malformed_missing_closers":
            _assert_serialized_array_sibling(got, shape, header)
        _assert_structured_compiled(
            _structured_lane(builtin),
            text,
            got,
            label=label,
            second_pass_clean=not (
                rules == ["auth_headers"] and nested_basic_prose_deferral
            ),
        )


class TestStructuredHeaderListAndArrayProperties:
    def test_nested_basic_prose_deferral_does_not_extend_to_log_all(self) -> None:
        text = '{"authorization": ["msg: Authorization: Bearer ***"]}'
        redactor = _structured_lane("log:all")

        out = tors.scrub_log_text(text, "all")

        assert out == '{"authorization": ["***"]}'
        assert redactor.scrub(out) == out
        assert redactor.find_spans(out) == []

    @given(case=_quoted_list_case())
    @settings(max_examples=160, deadline=None)
    def test_quoted_header_list_property_keeps_secrets_absent_and_frames_intact(
        self, case: tuple[str, str, str, int]
    ) -> None:
        _assert_quoted_list_structured(*case)

    @given(case=_cookie_quoted_case())
    @settings(max_examples=160, deadline=None)
    def test_quoted_cookie_property_keeps_secrets_absent_and_frames_intact(
        self, case: tuple[str, str, str, str, int]
    ) -> None:
        _assert_cookie_quoted_structured(*case)

    @given(case=_serialized_array_case())
    @settings(max_examples=200, deadline=None)
    def test_serialized_array_property_keeps_secrets_absent_and_frames_intact(
        self, case: tuple[str, str, str, int]
    ) -> None:
        _assert_serialized_array_structured(*case)


def _shape_of(text: str) -> str:
    if text.startswith("["):
        return "raw_array"
    if text.startswith("{'payload':"):
        return "repr"
    if text.startswith("'{"):
        return "repr_solo"
    if text.startswith('{"payload":'):
        return "nested"
    return "raw"


# --- the exhaustive sweep: the param-rule alphabet ------------------------------------
#
# Every string up to length 6 over [? & p w d = @] that contains a delimiter
# and a `p` (the shortest firing shape, `?pwd=x` aside, is 6 chars; without
# a `p` no name can match): 67,200 cells, the json_repair sweep's scale. The
# alphabet drops the value filler `x` on purpose — `=` and `@` as value
# chars exercise the value-class boundaries (a `?`/`=` inside a value, the
# empty-value non-match) more densely than another letter would.
_SWEEP_ALPHABET = ["?", "&", "p", "w", "d", "=", "@"]
_SWEEP_MAXLEN = 6


def _sweep_texts() -> list[str]:
    texts: list[str] = []
    for length in range(1, _SWEEP_MAXLEN + 1):
        for tup in itertools.product(_SWEEP_ALPHABET, repeat=length):
            s = "".join(tup)
            if ("?" in s or "&" in s) and "p" in s:
                texts.append(s)
    return texts


@pytest.mark.sweep
class TestExhaustiveSweep:
    def test_param_alphabet_parity(self) -> None:
        texts = _sweep_texts()
        executed = 0
        for text in texts:
            got = tors.scrub_log_text(text)
            want = reference_scrub_log_text(text)
            assert got == want, text
            for name in _SINGLE_RULE_LANES:
                _assert_one_round_parity(text, [name])
            executed += 1
        assert executed == _SWEEP_TEXT_COUNT, (
            f"expected {_SWEEP_TEXT_COUNT} sweep vectors, executed {executed}"
        )


# The conninfo value grammar's quoted legs are one of the two places the
# scanner reproduces a regex's GREEDY-WITH-BACKTRACKING parse by hand (the
# OAuth escape value class below is the other; the doubled quote is the
# grammar's only choice point). These cells pin that state machine directly:
# every quote-run parity around a value, every escape position, and the
# unquoted fallback, under both anchors.


def _quote_sweep_texts() -> list[str]:
    """Built lazily: the per-PR lanes never execute this sweep, so paying for
    the list at import time is pure cost on every non-sweep run."""
    return [
        f"{anchor}password={open_run}a{close_run}"
        for anchor in ("", "?", "host=db ")
        for open_run in ("'" * n for n in range(0, 5))
        for close_run in ("'" * n for n in range(0, 5))
    ] + [
        f"{anchor}password={prefix}{body}{suffix}"
        for anchor in ("", "?")
        for prefix in ("'", '"', "''", "\\'", '\\"')
        for body in ("a", "a'b", 'a"b', "a\\'b", "a b", "a\\", "a'", 'a"')
        for suffix in ("'", '"', "''", "\\'", "", "&x=1", " x")
    ]


@pytest.mark.sweep
class TestQuotedValueSweep:
    def test_quoted_value_parity(self) -> None:
        texts = _quote_sweep_texts()
        executed = 0
        for text in texts:
            got = tors.scrub_log_text(text)
            want = reference_scrub_log_text(text)
            assert got == want, text
            for name in _SINGLE_RULE_LANES:
                _assert_one_round_parity(text, [name])
            executed += 1
        assert executed == _QUOTE_SWEEP_TEXT_COUNT, (
            f"expected {_QUOTE_SWEEP_TEXT_COUNT} sweep vectors, executed {executed}"
        )


# The OAuth value class is the second hand-rolled state machine: the regex
# twin selects its value class from the opening frame. Normal quoted values
# consume every escape; escaped JSON distinguishes inner quote escapes from
# closers by their following context, resolving a structural closer against a
# later quote escape; unquoted values stop before quote escapes. Every
# length-<=4 string over this
# alphabet, in each of the four framings, pins that choice directly — `\\`,
# `\"`, `\'`, a trailing `\`, a bare quote mid-value, structural closers, and
# the `&` boundary — so a scanner/oracle divergence in any escape position
# fails here rather than silently under-redacting.
_OAUTH_ESCAPE_ALPHABET = ["\\", '"', "'", "x", "&", "u", "0", "}", "]"]
_OAUTH_ESCAPE_FRAMINGS = (
    "access_token={}&x=1",
    '"access_token": "{}", "expires_in": 3600',
    "'client_secret': '{}', 'scope': 'read'",
    '\\"client_assertion\\": \\"{}\\"',
)


def _oauth_escape_sweep_texts() -> list[str]:
    """Built lazily: 29,524 cells that only the sweep lane consumes."""
    return [
        framing.format("".join(tup))
        for length in range(5)
        for tup in itertools.product(_OAUTH_ESCAPE_ALPHABET, repeat=length)
        for framing in _OAUTH_ESCAPE_FRAMINGS
    ]


@pytest.mark.sweep
class TestOauthEscapeSweep:
    def test_oauth_escape_parity(self) -> None:
        texts = _oauth_escape_sweep_texts()
        executed = 0
        for text in texts:
            got = tors.scrub_log_text(text, ["oauth_tokens"])
            want = reference_scrub_log_text(text, ["oauth_tokens"])
            assert got == want, text
            _assert_one_round_parity(text, ["oauth_tokens"])
            executed += 1
        assert executed == _OAUTH_ESCAPE_SWEEP_TEXT_COUNT, (
            f"expected {_OAUTH_ESCAPE_SWEEP_TEXT_COUNT} sweep vectors, executed {executed}"
        )


# --- the timing-lane CPU cells: the needle-chain linearity contract ---------------------
#
# Linearity is measured in calling-thread CPU time, not wall: the scrubbed work
# is single-threaded CPU (``py.detach`` keeps it on the calling thread), so a
# saturated or oversubscribed runner stretches wall without changing the work.
# The absolute ceilings below therefore judge the pass's own cost at any ambient
# load; the paired auth-anchor cell additionally pins the growth ratio over a
# doubling via ``min_thread_cpu_pair_ms`` + ``first_clean_ratio``.


@pytest.mark.timing
def test_scrub_escaped_needle_chain_stays_linear_on_the_ws_run_shape() -> None:
    """The escaped pass's linearity contract as a calling-thread CPU ceiling:
    the 235KB worst shape of the needle-chain lane above (3,200 ``\\nDETAIL:``
    needles sharing one line, then a 200k trailing-whitespace run) scrubs
    inside 60ms of thread CPU. Derivation: the memoized pass is linear and
    measures ~0.4ms on this box (min-of-7, release), so 60ms is a ~140x sanity
    margin that only a complexity regression can reach — without memoization,
    per-needle line-state recomputation was O(K*M) (~350ms on this exact
    input), so a return to the superlinear scan overshoots the ceiling ~6x
    while any linear implementation — even one two orders of magnitude slower
    per byte — stays under. Thread CPU ignores scheduler descheduling, so a
    loaded runner cannot stretch the linear pass past the ceiling; the debug
    (maturin-develop) build still runs an order of magnitude slower than
    release — run timing cells in release. A timing-lane cell: the timing
    lane's 3.12 leg runs it, per-PR matrix legs deselect it
    (``-m "not timing and not sweep"``)."""
    text = _NEEDLE_CHAIN_UNIT * 3_200 + " " * 200_000
    assert min_thread_cpu_ms(lambda: tors.scrub_log_text(text), samples=7) < 60.0


@pytest.mark.timing
@pytest.mark.parametrize(
    "rules",
    [["uri_userinfo"], ["uri_userinfo_full"]],
    ids=["password-mode", "full-mode"],
)
def test_scrub_userinfo_fail_chain_stays_linear(rules: list[str]) -> None:
    """Linearity contract as a calling-thread CPU ceiling, for both userinfo
    modes: K=2000 failed anchors sharing one 200k tail (``"a://u:"*K + "p"*M``,
    no ``@`` anywhere) scrub inside 60ms of thread CPU. Each authority scan
    tiles at the next ``/`` so the repeated anchors stay linear (<1ms instead
    of O(K*M) tail re-walks), giving a ~60x+ margin only a complexity
    regression can reach. The canonical-port right-context scan gets the same
    ceiling over one long missing-``=`` key run, which must reject in a single
    linear walk. Timing-lane (``-m timing``): the 3.12 leg runs it, per-PR legs
    deselect it."""
    text = _userinfo_fail_chain(2000, 200_000)
    assert tors.scrub_log_text(text, rules) == reference_scrub_log_text(text, rules)
    assert min_thread_cpu_ms(
        lambda: tors.scrub_log_text(text, rules), samples=7
    ) < 60.0
    key_run = "url=https://x:8080&" + "k" * 200_000 + "@example.test"
    assert tors.scrub_log_text(key_run, rules) == reference_scrub_log_text(
        key_run, rules
    )
    assert min_thread_cpu_ms(
        lambda: tors.scrub_log_text(key_run, rules), samples=7
    ) < 60.0


@pytest.mark.timing
def test_scrub_userinfo_escaped_detail_gutter_flood_stays_linear() -> None:
    """Linearity contract for both the flattened `[ \\t|+]*` oracle regexes
    and the native Rust gutter scanner: a gutter flood with no `DETAIL:`
    terminator must complete in one linear pass (measuring <1ms) inside the
    60ms calling-thread CPU ceiling for both escaped and real-newline shapes."""
    # Bounded oracle timing regression first: with nested `(?:[ \t]*[|+][ \t]*)*`
    # backtracking, k=8 explodes past tens of seconds; flat `[ \t|+]*` runs
    # in <0.1ms for both escaped and real-newline twins.
    oracle_escaped = "a://u:\\n" + "    +   | " * 8
    oracle_real = "\n" + "    +   | " * 8
    assert min_thread_cpu_ms(
        lambda: reference_scrub_log_text(oracle_escaped), samples=7
    ) < 60.0
    assert min_thread_cpu_ms(
        lambda: reference_scrub_log_text(oracle_real), samples=7
    ) < 60.0
    assert tors.scrub_log_text(oracle_escaped) == reference_scrub_log_text(oracle_escaped)
    assert tors.scrub_log_text(oracle_real) == reference_scrub_log_text(oracle_real)

    # Full 40KB native linearity ceiling for both escaped and real-newline floods.
    escaped_flood = "a://u:\\n" + "    +   | " * 4_000
    real_flood = "\n" + "    +   | " * 4_000
    assert tors.scrub_log_text(escaped_flood, ["uri_userinfo"]) == reference_scrub_log_text(
        escaped_flood, ["uri_userinfo"]
    )
    assert tors.scrub_log_text(escaped_flood) == reference_scrub_log_text(escaped_flood)
    assert tors.scrub_log_text(real_flood) == reference_scrub_log_text(real_flood)
    assert min_thread_cpu_ms(
        lambda: tors.scrub_log_text(escaped_flood, ["uri_userinfo"]), samples=7
    ) < 60.0
    assert min_thread_cpu_ms(
        lambda: tors.scrub_log_text(escaped_flood), samples=7
    ) < 60.0
    assert min_thread_cpu_ms(
        lambda: tors.scrub_log_text(real_flood), samples=7
    ) < 60.0


@pytest.mark.timing
@pytest.mark.parametrize(
    ("rule", "unit"),
    [
        ("auth_headers", "Authorization"),
        ("auth_headers", "Bearer "),
        ("auth_headers", "Token "),
        ("auth_headers", "Basic "),
        ("bare_bearer", "Bearer a:b "),
        ("bare_bearer", "bearer _ "),
        ("cookie_headers", "Cookie: "),
        ("cookie_headers", "Set-Cookie: chocolate "),
        ("cookie_headers", "Cookie: a"),
        ("oauth_tokens", "access_token:"),
        ("oauth_tokens", "?access_token="),
        ("uri_query_creds_extended", "xkey=v&"),
        ("jwt_tokens", "eyJ"),
        ("presigned_url_sigs", ";sig="),
        ("pem_key_truncated", "-----BEGIN RSA PRIVATE KEY-----\n"),
    ],
    ids=[
        "authorization-flood",
        "bearer-flood",
        "token-flood",
        "basic-flood",
        "bare-bearer-boundary-flood",
        "bare-bearer-shape-flood",
        "cookie-empty-flood",
        "set-cookie-prose-flood",
        "cookie-no-eq-flood",
        "oauth-colon-flood",
        "oauth-eq-flood",
        "extended-eq-flood",
        "jwt-head-flood",
        "signature-flood",
        "unterminated-pem-flood",
    ],
)
def test_protocol_scanners_stay_within_cpu_ceiling_on_near_miss_floods(
    rule: str, unit: str
) -> None:
    """The new scanners' linearity contract as a calling-thread CPU ceiling: a
    repeated near-miss head that never completes (`Authorization` with no
    colon, `Bearer` with no value, a bare `eyJ` run, a `;sig=` with an empty
    value, an `xkey=v&` flood whose longest-first name walk fails the `[?&]`
    anchor, an unterminated PEM header) must cost one pass, not a rescan per
    candidate. Each lane scrubs 200KB and 400KB of the unit under its own rule
    inside 60ms of thread CPU — measured min-of-7 on the dev box is ~0.2-3.3ms
    at 200KB and ~0.3-6.8ms at 400KB, an 8-180x margin only a complexity
    regression can reach (a quadratic rescan-per-candidate pass on 200KB costs
    ~100-500ms on these repeated `Authorization`, `Bearer`, `eyJ`, `=`, `:`,
    `;` and unterminated-PEM shapes). No RATIO is asserted: sub-millisecond
    samples sit on the frequency-ramp/cache cliff, where the linear baseline
    drifts past any fixed ratio band under scheduler load, while the
    thread-CPU ceiling is independent of ambient descheduling and still
    separates the two complexity classes with zero ratio noise. Timing-lane:
    the 3.12 leg runs it, per-PR legs deselect it."""
    text = unit * (200_000 // len(unit))
    large = text + text
    assert min_thread_cpu_ms(
        lambda: tors.scrub_log_text(text, [rule]), samples=7
    ) < 60.0, rule
    assert min_thread_cpu_ms(
        lambda: tors.scrub_log_text(large, [rule]), samples=7
    ) < 60.0, rule


@pytest.mark.timing
@pytest.mark.parametrize(
    ("rules", "unit", "expected_fragment"),
    [
        (
            [
                "auth_headers",
                "auth_headers_strict",
                "cookie_headers",
                "api_key_headers",
                "oauth_tokens",
            ],
            "Authorization: Bearer ",
            "Authorization: Bearer ***",
        ),
        (LOG_RULES_ALL, "Authorization: Bearer ", "Authorization: Bearer ***"),
        (
            LOG_RULES_DEFAULT,
            "Authorization: Bearer Cookie: sid=secret123\n",
            "Cookie: ***",
        ),
        (
            LOG_RULES_ALL,
            "Authorization: Bearer X-Authorization: Basic secret123\n",
            "Authorization: Bearer ***",
        ),
    ],
    ids=[
        "strict-complement-and-owners",
        "all-preset",
        "default-active-cookie-owner",
        "all-nested-legacy-anchor",
    ],
)
def test_auth_anchor_preservation_flood_stays_linear(
    rules: list[str], unit: str, expected_fragment: str | None
) -> None:
    """Strict subsumption, the legacy complement, and active-owner anchor
    scans stay linear on repeated near-miss and nested-anchor auth headers.
    Composed presets exercise several auth lanes over the same
    repeated-header flood: a release build measures roughly 15ms of
    calling-thread CPU at 200KB and 31ms at 400KB (a ~2.0x doubling). The cell
    measures the calling thread's CPU over an equal-span pair
    (``min_thread_cpu_pair_ms``) so ambient scheduler load cannot stretch the
    linear pass into a false failure, and judges the 200KB -> 400KB doubling
    against the shared 3.0x linear gate plus the 150ms thread-CPU ceiling: a
    superlinear rescan-per-candidate pass measures ~4x per doubling and trips
    the gate, while any linear pass stays far under the ceiling."""
    text = unit * (200_000 // len(unit))
    large = text + text
    out = tors.scrub_log_text(text, rules)
    if expected_fragment is not None:
        assert expected_fragment in out
        assert "secret123" not in out
    else:
        assert out == text

    def measure() -> list[float]:
        return list(
            min_thread_cpu_pair_ms(
                lambda: tors.scrub_log_text(text, rules),
                lambda: tors.scrub_log_text(large, rules),
            )
        )

    def check(pair: collections.abc.Sequence[float]) -> None:
        small_ms, large_ms = pair
        assert small_ms < 150.0 and large_ms < 150.0, (
            f"{rules}: thread CPU {small_ms:.2f}ms -> {large_ms:.2f}ms exceeds "
            "the 150ms ceiling"
        )
        assert large_ms <= 3.0 * small_ms, (
            f"{rules}: cost grew {small_ms:.2f}ms -> {large_ms:.2f}ms for a 2x "
            f"input ({large_ms / small_ms:.2f}x, allowed 3.0x): the auth anchor "
            "flood grew superlinear"
        )

    first_clean_ratio(
        measure,
        check,
        samples=3,
        label=f"the auth anchor flood pin ({rules})",
        unit="ms CPU",
    )


# The anchor-handoff and quote-lookahead scaling floods live in
# `tests/test_scaling_pins.py::TestAnchorHandoffAndQuoteLookaheadScaling`, which
# pins the same exact outputs plus the one-call fixed point on every size.


@pytest.mark.timing
@pytest.mark.parametrize(
    "unit",
    [
        'Cookie: sid="abc"; theme=dark\n',
        '{"msg":"request had cookie: sid=abc; theme=dark","level":"INFO"}\n',
        '{"Cookie": "sid=abc; b=2", "ok": 1}\n',
        r'\"Cookie\": \"sid=abc; Path=/\"' + "\n",
    ],
    ids=[
        "cookie-accepted-bare",
        "cookie-accepted-json-embedded",
        "cookie-accepted-quoted",
        "cookie-accepted-escaped",
    ],
)
def test_cookie_headers_stays_within_cpu_ceiling_on_accepted_shapes(unit: str) -> None:
    """Accepted-shape linearity gate for ``cookie_headers`` across bare,
    JSON-embedded, quoted, and escaped-quoted streams (200KB and 400KB inside
    60ms of calling-thread CPU; measured ~0.4-1.0ms at 200KB and ~0.7-1.9ms at
    400KB, independent of ambient scheduler load)."""
    text = unit * (200_000 // len(unit))
    large = text + text
    assert min_thread_cpu_ms(
        lambda: tors.scrub_log_text(text, ["cookie_headers"]), samples=7
    ) < 60.0, unit
    assert min_thread_cpu_ms(
        lambda: tors.scrub_log_text(large, ["cookie_headers"]), samples=7
    ) < 60.0, unit


def test_reference_oracle_handles_string_preset_names_explicitly() -> None:
    sample = "Authorization: Bearer X-Authorization: Basic secret123"
    for preset, expected in (
        ("default", "Authorization: Bearer X-Authorization: Basic ***"),
        ("all", "Authorization: Bearer ***"),
    ):
        assert reference_scrub_log_text(sample, preset) == tors.scrub_log_text(sample, preset)
        assert reference_scrub_log_text(sample, preset) == expected
    truncated_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIB"
    assert reference_scrub_log_text(truncated_pem, "default") == truncated_pem
    assert tors.scrub_log_text(truncated_pem, "default") == truncated_pem
    assert reference_scrub_log_text(truncated_pem, "all") == "***"
    assert tors.scrub_log_text(truncated_pem, "all") == "***"
    with pytest.raises(ValueError, match="unknown rules preset"):
        reference_scrub_log_text(sample, "bogus")


_SERIALIZED_ARRAY_PARITY_HEADERS = (
    ("cookie_headers", ("set-cookie", "cookie"), "session={secret}; Path=/", "***"),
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
        "***",
    ),
    (
        "auth_headers",
        ("proxy-authorization", "proxy_authorization", "authorization"),
        "Bearer {secret}",
        "Bearer ***",
    ),
    (
        "auth_headers_extended",
        ("proxy-authorization", "proxy_authorization", "authorization"),
        "Bearer {secret}",
        "Bearer ***",
    ),
    (
        "auth_headers_strict",
        ("proxy-authorization", "proxy_authorization", "authorization"),
        "Bearer {secret}",
        "Bearer ***",
    ),
)


def _serialized_array_renditions(value: dict[str, object]) -> tuple[str, ...]:
    pretty = json.dumps(value, indent=2)
    return (
        json.dumps(value),
        pretty,
        pretty.replace("\n", "\r\n"),
        json.dumps(json.dumps(value)),
        repr(json.dumps(value)),
        repr({"payload": json.dumps(value, indent=2)}),
        repr(value),
    )


def test_serialized_header_array_lanes_match_reference_one_shot() -> None:
    for lane, headers, template, masked in _SERIALIZED_ARRAY_PARITY_HEADERS:
        redactor = tors.CompiledRedactor(
            [tors.Rule.builtin(lane, f"log:{lane}")]
        )
        for header in headers:
            obj = {
                header: [
                    template.format(secret="SECRETALPHA"),
                    template.format(secret="SECRETBETA"),
                ],
                "user": "ada",
            }
            expected_obj = {header: [masked, masked], "user": "ada"}
            for text, expected in zip(
                _serialized_array_renditions(obj),
                _serialized_array_renditions(expected_obj),
                strict=True,
            ):
                once = reference.reference_scrub_log_text_once(text, [lane])
                assert redactor.scrub(text) == once, (lane, header, text)
                assert tors.scrub_log_text(
                    text, [lane]
                ) == reference.reference_scrub_log_text(text, [lane])
                out = tors.scrub_log_text(text, [lane])
                assert out == expected, (lane, header, text)
                assert "SECRETALPHA" not in out
                assert "SECRETBETA" not in out
                assert tors.scrub_log_text(out, [lane]) == out


_NEW_GRAMMAR_MARKER = "SECRETMARK42"

_NEW_GRAMMAR_FLAT_CASES = (
    (
        'Authorization: "a", ' + _NEW_GRAMMAR_MARKER,
        ["auth_headers_strict"],
        "Authorization: ***",
    ),
    (
        'Authorization: k1, "' + _NEW_GRAMMAR_MARKER + '"',
        ["auth_headers_strict"],
        "Authorization: ***",
    ),
    (
        'Authorization: "a",' + _NEW_GRAMMAR_MARKER,
        ["auth_headers_strict"],
        "Authorization: ***",
    ),
    (
        'Cookie: theme="dark", session=' + _NEW_GRAMMAR_MARKER,
        ["cookie_headers"],
        "Cookie: ***",
    ),
    (
        'Cookie: a="1", b="' + _NEW_GRAMMAR_MARKER + '", c=other',
        ["cookie_headers"],
        "Cookie: ***",
    ),
)


@pytest.mark.parametrize(
    ("text", "rules", "expected"),
    _NEW_GRAMMAR_FLAT_CASES,
    ids=[
        "strict-quoted-pair",
        "strict-mixed-bare-quoted",
        "strict-compact-quoted",
        "cookie-quoted-pair",
        "cookie-multiple-quoted",
    ],
)
def test_new_header_list_and_cookie_grammar_keeps_secrets_absent_and_is_fixed_point(
    text: str, rules: list[str], expected: str
) -> None:
    out = tors.scrub_log_text(text, rules)

    assert out == expected
    assert _NEW_GRAMMAR_MARKER not in out
    assert reference.reference_scrub_log_text(text, rules) == expected
    assert tors.scrub_log_text(out, rules) == out


_NEW_GRAMMAR_SERIALIZED_CASES = (
    (
        "cookie_headers",
        "cookie",
        ("msg: Cookie: sid=" + _NEW_GRAMMAR_MARKER, "other"),
        ("msg: Cookie: ***", "other"),
    ),
    (
        "api_key_headers",
        "x-api-key",
        ("msg: x-api-key: " + _NEW_GRAMMAR_MARKER, "other"),
        ("***", "***"),
    ),
    (
        "auth_headers",
        "authorization",
        ("msg: Authorization: Bearer " + _NEW_GRAMMAR_MARKER, "other"),
        ("msg: Authorization: Bearer ***", "other"),
    ),
    (
        "auth_headers_extended",
        "authorization",
        ("msg: Authorization: Bearer " + _NEW_GRAMMAR_MARKER, "other"),
        ("msg: Authorization: Bearer ***", "other"),
    ),
    (
        "auth_headers_strict",
        "authorization",
        ("msg: Authorization: Bearer " + _NEW_GRAMMAR_MARKER, "other"),
        ("***", "***"),
    ),
)


@pytest.mark.parametrize(
    ("lane", "header", "elements", "masked_elements"),
    _NEW_GRAMMAR_SERIALIZED_CASES,
    ids=[case[0] for case in _NEW_GRAMMAR_SERIALIZED_CASES],
)
def test_new_serialized_header_array_grammar_keeps_secrets_absent_across_depths(
    lane: str,
    header: str,
    elements: tuple[str, ...],
    masked_elements: tuple[str, ...],
) -> None:
    obj = {header: list(elements), "user": "ada"}
    expected_obj = {header: list(masked_elements), "user": "ada"}
    for depth in (0, 1, 2):
        text = json.dumps(obj)
        expected = json.dumps(expected_obj)
        for _ in range(depth):
            text = json.dumps(text)
            expected = json.dumps(expected)

        out = tors.scrub_log_text(text, [lane])

        assert out == expected, (lane, depth)
        assert _NEW_GRAMMAR_MARKER not in out, (lane, depth)
        assert reference.reference_scrub_log_text(text, [lane]) == expected, (
            lane,
            depth,
        )
        assert tors.scrub_log_text(out, [lane]) == out, (lane, depth)
        parsed: object = json.loads(out)
        for _ in range(depth):
            assert isinstance(parsed, str)
            parsed = json.loads(parsed)
        assert isinstance(parsed, dict)
        assert parsed["user"] == "ada", (lane, depth)
        assert parsed[header] == list(masked_elements), (lane, depth)


def test_reference_strict_array_candidate_frames_match_emitted_any() -> None:
    anchors = reference._PreservedAnchors(auth_strict=True)
    strict_frames: list[tuple[int, int]] = []
    candidates: list[tuple[int, int]] = []
    spans = reference._auth_headers_strict_spans(
        '{"authorization": ["***"]}', strict_frames, anchors, candidates
    )
    assert spans == []
    assert strict_frames and candidates == []

    strict_frames = []
    candidates = []
    spans = reference._auth_headers_strict_spans(
        '{"authorization": ["Bearer SECRETALPHA"]}',
        strict_frames,
        anchors,
        candidates,
    )
    assert spans
    assert strict_frames and candidates


def test_reference_strict_candidate_frames_skip_clean_correlation_frames() -> None:
    anchors = reference._PreservedAnchors(auth_strict=True)
    strict_frames: list[tuple[int, int]] = []
    candidates: list[tuple[int, int]] = []
    spans = reference._auth_headers_strict_spans(
        "Authorization: Bearer~2cfeea2142b1 :: 401",
        strict_frames,
        anchors,
        candidates,
    )
    assert spans == []
    assert strict_frames == [(0, 34)]
    assert candidates == []

    guarded = "Authorization: Bearer~2cfeea2142b1 Bearer secret_token_123456"
    strict_frames = []
    candidates = []
    spans = reference._auth_headers_strict_spans(
        guarded, strict_frames, anchors, candidates
    )
    assert spans == [(35, 61)]
    assert strict_frames == [(0, 61)]
    assert candidates == [(0, 61)]


_CONNINFO_SAFE_SCALARS = st.one_of(
    st.text(alphabet="abcXYZ019 {}[]():,'\\", max_size=12),
    st.integers(-10, 10),
    st.booleans(),
    st.none(),
)
_CONNINFO_SAFE_VALUES = st.recursive(
    _CONNINFO_SAFE_SCALARS,
    lambda children: st.one_of(
        st.lists(children, max_size=3),
        st.dictionaries(
            st.sampled_from(("msg", "level", "token", "next")),
            children,
            max_size=3,
        ),
    ),
    max_leaves=8,
)


@given(
    payload=_CONNINFO_SAFE_VALUES,
    depth=st.integers(0, 2),
    method=st.sampled_from(("POST", "")),
    spaced=st.booleans(),
)
@settings(max_examples=200, deadline=None)
def test_conninfo_nested_safe_siblings_survive_serializer_arities(
    payload: object, depth: int, method: str, spaced: bool
) -> None:
    value = {
        "request": {
            "url": "https://x?password=SECRETMARK42",
            "payload": payload,
            "method": method,
        },
        "status": 200,
    }
    separators = (", ", ": ") if spaced else (",", ":")
    text = json.dumps(value, separators=separators)
    for _ in range(depth):
        text = json.dumps(text, separators=separators)
    expected = text.replace("SECRETMARK42", "***")
    rules = ["uri_query_creds_extended"]
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("query", "log:uri_query_creds_extended")]
    )

    out = tors.scrub_log_text(text, rules)

    assert out == expected
    assert redactor.scrub(text) == expected
    assert reference_scrub_log_text_once(text, rules) == expected
    assert "SECRETMARK42" not in out
    assert tors.scrub_log_text(out, rules) == out
    assert redactor.scrub(out) == out
    assert reference_scrub_log_text_once(out, rules) == out
    for _ in range(depth + 1):
        out_obj = json.loads(out)
        expected_obj = json.loads(expected)
        assert out_obj == expected_obj
        out, expected = out_obj, expected_obj
        if not isinstance(out, str):
            assert out["request"]["method"] == method
            assert out["status"] == 200
    out = tors.scrub_log_text(text, rules)
    assert reference_scrub_log_text(text, rules) == out


@pytest.mark.parametrize(
    ("text", "rules", "expected"),
    [
        (
            '{"url": "https://x?password=secret", "token": "SECRETMARK42"}',
            LOG_RULES_ALL,
            '{"url": "https://x?password=***"}',
        ),
        (
            '{"url":"https://x?password=secret", "next":"SECRETMARK42',
            LOG_RULES_ALL,
            '{"url":"https://x?password=***',
        ),
        (
            '{"request":{"url":"https://x?password=secret","method":"POST"},"status":200}',
            LOG_RULES_ALL,
            '{"request":{"url":"https://x?password=***","method":"POST"},"status":200}',
        ),
        (
            r'GET https://x?api_key=\tSECRETMARK42',
            LOG_RULES_ALL,
            r'GET https://x?api_key=\t***',
        ),
        (
            "Authorization: Bearer abcdef123456 ApiKey SECRETMARK42",
            ["auth_headers_strict"],
            "Authorization: Bearer ***",
        ),
        (
            'Authorization: Bearer abcdef123456 :: 401 "ApiKey SECRETMARK42"',
            ["auth_headers_strict"],
            "Authorization: Bearer ***",
        ),
        (
            '{\n  "msg": "password=SECRETMARK42",\n  "user": "ada"\n}',
            LOG_RULES_ALL,
            '{\n  "msg": "password=***",\n  "user": "ada"\n}',
        ),
        (
            '{\n  "msg": "password=SECRETMARK42", "user": "ada"\n}',
            LOG_RULES_ALL,
            '{\n  "msg": "password=***", "user": "ada"\n}',
        ),
        (
            '{\n  "items": [\n    "safe", "password=SECRETMARK42", "safe2"\n  ]\n}',
            LOG_RULES_ALL,
            '{\n  "items": [\n    "safe", "password=***", "safe2"\n  ]\n}',
        ),
        (
            '{\n  "outer": {\n    "msg": "password=SECRETMARK42"}, "user": "ada"\n}',
            LOG_RULES_ALL,
            '{\n  "outer": {\n    "msg": "password=***"}, "user": "ada"\n}',
        ),
        (
            '{\n  "items": [\n    "password=SECRETMARK42"], "user": "ada"\n}',
            LOG_RULES_ALL,
            '{\n  "items": [\n    "password=***"], "user": "ada"\n}',
        ),
        (
            '{\n  "msg": "password=SECRETMARK42"} tail',
            LOG_RULES_ALL,
            '{\n  "msg": "password=***"} tail',
        ),
        (
            '{\n  "msg": "password=SECRETMARK42"} " extra"',
            LOG_RULES_ALL,
            '{\n  "msg": "password=***"} " extra"',
        ),
        (
            '{\n  "outer": {\n    "msg": "password=SECRETMARK42"} "token": "SECRETMARK42"\n}',
            LOG_RULES_ALL,
            '{\n  "outer": {\n    "msg": "password=***\n}',
        ),
        (
            '{\n  "msg": "password=SECRETMARK42", "token": "SECRETMARK42"\n}',
            LOG_RULES_ALL,
            '{\n  "msg": "password=***\n}',
        ),
        (
            '{"outer":{"msg":"password=SECRETMARK41"},"token":"SECRETMARK42"}',
            LOG_RULES_ALL,
            '{"outer":{"msg":"password=***',
        ),
        (
            '{"msg":"password=SECRETMARK41" "password":"SECRETMARK42"}',
            LOG_RULES_ALL,
            '{"msg":"password=***"}',
        ),
        (
            '{"msg":"password=SECRETMARK41"\t"password":"SECRETMARK42"}',
            LOG_RULES_ALL,
            '{"msg":"password=***"}',
        ),
        (
            repr(json.dumps({"msg": "password=SECRETMARK42", "user": "ada"})),
            LOG_RULES_ALL,
            repr(json.dumps({"msg": "password=***", "user": "ada"})),
        ),
        (
            '"password="password=S',
            LOG_RULES_ALL,
            '"password="password=***',
        ),
        (
            r'\"password="foo\"bar"',
            LOG_RULES_ALL,
            r'\"password=***',
        ),
    ],
    ids=[
        "spaced-credential-sibling",
        "malformed-spaced-tail",
        "nested-string-sibling",
        "leading-escaped-whitespace",
        "nested-known-scheme",
        "quoted-status-credential",
        "pretty-json-record",
        "pretty-json-same-line-sibling",
        "pretty-json-later-array-element",
        "pretty-json-nested-object-close-sibling",
        "pretty-json-nested-array-close-sibling",
        "pretty-json-close-trailing-text",
        "pretty-json-close-quoted-trailing-text",
        "pretty-json-close-missing-comma-credential",
        "pretty-json-credential-sibling",
        "compact-nested-close-credential-sibling",
        "compact-whitespace-credential-sibling-space",
        "compact-whitespace-credential-sibling-tab",
        "repr-json-record",
        "absent-value-nested-credential",
        "quoted-leg-wrapper-clamp",
    ],
)
def test_conninfo_and_tail_hardening_parity(
    text: str, rules: collections.abc.Sequence[str], expected: str
) -> None:
    out = tors.scrub_log_text(text, rules)

    assert out == expected
    assert reference_scrub_log_text(text, rules) == expected
    assert "SECRETMARK42" not in out
    assert tors.scrub_log_text(out, rules) == out


def test_mixed_delimiter_glued_headers_match_the_cache_free_oracle() -> None:
    text = "authorization: a key=bauthorization=a key=b" * 4
    rules = ("auth_headers_strict",)

    out = tors.scrub_log_text(text, rules)

    assert out == "authorization: ***"
    assert "key=b" not in out
    assert "authorization=a" not in out
    assert out == reference.reference_scrub_log_text_once(text, rules)
    assert tors.scrub_log_text(out, rules) == out
    assert reference.reference_scrub_log_text_once(out, rules) == out


_URI_QUERY_HEADER_NAMES = (
    "x-goog-api-key",
    "x_goog_api_key",
    "x-api-key",
    "x_api_key",
    "api-key",
    "api_key",
    "proxy-authorization",
    "proxy_authorization",
    "authorization",
)
_URI_QUERY_RULE_SETS = (
    ("api_key_headers",),
    ("auth_headers_strict",),
    ("api_key_headers", "uri_query_creds_extended"),
    ("auth_headers_strict", "api_key_headers"),
    LOG_RULES_ALL,
)
_URI_QUERY_PARITY_CASES = tuple(
    (name, prefix, rules)
    for name in _URI_QUERY_HEADER_NAMES
    for prefix in ("?", "&")
    for rules in _URI_QUERY_RULE_SETS
    if (
        ("authorization" in name and "auth_headers_strict" in rules)
        or ("authorization" not in name and "api_key_headers" in rules)
    )
)


@pytest.mark.parametrize(("name", "prefix", "rules"), _URI_QUERY_PARITY_CASES)
def test_uri_query_header_boundaries_match_the_cache_free_oracle(
    name: str, prefix: str, rules: tuple[str, ...]
) -> None:
    text = f"GET https://x/v1{prefix}{name}=tok_secret rejected"
    expected = (
        f"GET https://x/v1{prefix}{name}=***"
        if "authorization" in name
        else f"GET https://x/v1{prefix}{name}=*** rejected"
    )

    out = tors.scrub_log_text(text, rules)

    assert out == expected, (text, rules)
    assert reference.reference_scrub_log_text(text, rules) == expected
    assert reference.reference_scrub_log_text_once(text, rules) == expected
    assert tors.scrub_log_text(out, rules) == out
    assert reference.reference_scrub_log_text(out, rules) == out

    if "authorization" in name:
        known = f"GET https://x/v1{prefix}{name}=Bearer tok123 rejected"
        known_expected = f"GET https://x/v1{prefix}{name}=Bearer *** rejected"
        known_out = tors.scrub_log_text(known, rules)
        assert known_out == known_expected, (known, rules)
        assert reference.reference_scrub_log_text(known, rules) == known_expected
        assert reference.reference_scrub_log_text_once(known, rules) == known_expected
        assert tors.scrub_log_text(known_out, rules) == known_out


@pytest.mark.parametrize(
    ("text", "rules", "expected"),
    [
        (
            "?authorization=CustomScheme SECRETVALUE rejected&flag",
            ("auth_headers_strict",),
            "?authorization=***&flag",
        ),
        (
            "?authorization=CustomScheme SECRETVALUE rejected&tag[]=public",
            ("auth_headers_strict",),
            "?authorization=***&tag[]=public",
        ),
        (
            "?authorization=CustomScheme SECRETVALUE VALUE&(x)",
            ("auth_headers_strict",),
            "?authorization=***&(x)",
        ),
        (
            "?authorization=CustomScheme SECRETVALUE rejected&flag",
            LOG_RULES_ALL,
            "?authorization=***&flag",
        ),
        (
            "?authorization=CustomScheme SECRETVALUE rejected&Bearer SECRET2",
            ("auth_headers_strict",),
            "?authorization=***",
        ),
        (
            "?authorization=CustomScheme SECRETVALUE rejected&Bearer SECRET2&flag",
            ("auth_headers_strict",),
            "?authorization=***",
        ),
        (
            "?authorization=CustomScheme SECRETVALUE rejected&Bearer SECRET2&next=1",
            ("auth_headers_strict",),
            "?authorization=***&next=1",
        ),
        (
            "?authorization=CustomScheme SECRETVALUE Cookie: sid=1&flag",
            ("auth_headers_strict",),
            "?authorization=***",
        ),
        (
            "?authorization=CustomScheme SECRETVALUE Cookie: sid=1&flag",
            LOG_RULES_ALL,
            "?authorization=*** Cookie: ***",
        ),
        (
            "?authorization=;Custom SECRET&Bearer SECRET2",
            ("auth_headers_strict",),
            "?authorization=***",
        ),
        (
            "?authorization=;Custom SECRET&Bearer SECRET2&flag",
            ("auth_headers_strict",),
            "?authorization=***",
        ),
        (
            "?authorization=;Custom SECRET&Bearer SECRET2&next=1",
            ("auth_headers_strict",),
            "?authorization=***&next=1",
        ),
        (
            "?authorization=;Custom SECRET&flag",
            ("auth_headers_strict",),
            "?authorization=***&flag",
        ),
        (
            "?authorization=opaque_tok&Bearer SECRET2",
            ("auth_headers_strict",),
            "?authorization=***",
        ),
        (
            "Authorization=opaque_tok&Bearer SECRET2",
            ("auth_headers_strict",),
            "Authorization=***",
        ),
        (
            "Authorization=opaque_tok&next=1",
            ("auth_headers_strict",),
            "Authorization=***&next=1",
        ),
        (
            "authorization=CustomScheme SECRETVALUE rejected&flag",
            ("auth_headers_strict",),
            "authorization=***&flag",
        ),
        (
            '?authorization=CustomScheme tok"a&b" tail&flag',
            ("auth_headers_strict",),
            "?authorization=***&flag",
        ),
        (
            '?authorization=CustomScheme tok"unclosed&flag',
            ("auth_headers_strict",),
            "?authorization=***",
        ),
    ],
)
def test_uri_query_nested_amp_sibling_boundaries_match_the_cache_free_oracle(
    text: str, rules: collections.abc.Sequence[str], expected: str
) -> None:
    out = tors.scrub_log_text(text, rules)

    assert out == expected, (text, rules)
    assert reference.reference_scrub_log_text(text, rules) == expected
    assert reference.reference_scrub_log_text_once(text, rules) == expected
    assert tors.scrub_log_text(out, rules) == out
    assert reference.reference_scrub_log_text(out, rules) == out


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            '?authorization=Bearer SECRETVALUE""&next=1',
            "?authorization=Bearer ***&next=1",
        ),
        (
            '?authorization=Bearer SECRETVALUE"" SECRET2&flag',
            "?authorization=Bearer ***",
        ),
        (
            '?authorization=Bearer SECRETVALUE"\u00a0" SECRET2&flag',
            "?authorization=Bearer ***",
        ),
    ],
    ids=[
        "empty-quote-before-query-sibling",
        "empty-quote-before-credential-tail",
        "unicode-whitespace-quote-before-credential-tail",
    ],
)
def test_uri_query_blank_quote_resume_matches_cache_free_oracle(
    text: str, expected: str
) -> None:
    rules = ("auth_headers_strict",)

    out = tors.scrub_log_text(text, rules)

    assert out == expected
    assert "SECRETVALUE" not in out
    assert "SECRET2" not in out
    assert reference.reference_scrub_log_text_once(text, rules) == expected
    assert reference_scrub_log_text(text, rules) == expected
    assert tors.scrub_log_text(out, rules) == out


@pytest.mark.parametrize("quote", ['""', '" "'], ids=["empty", "whitespace"])
def test_uri_query_blank_quote_preserves_glued_companion_anchor(quote: str) -> None:
    text = f"?authorization=Bearer SECRETVALUE{quote}x-api-key:SECRET2"
    expected = "?authorization=Bearer ***x-api-key:***"

    out = tors.scrub_log_text(text, LOG_RULES_ALL)

    assert out == expected
    assert "SECRETVALUE" not in out
    assert "SECRET2" not in out
    assert reference.reference_scrub_log_text_once(text, LOG_RULES_ALL) == expected
    assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
    assert tors.scrub_log_text(out, LOG_RULES_ALL) == out


@given(
    name=st.sampled_from(_URI_QUERY_HEADER_NAMES),
    prefix=st.sampled_from(["?", "&"]),
    key_quoted=st.booleans(),
    value=st.sampled_from(
        [
            "tok_secret",
            '"tok_secret"',
            '"a&token=secret"',
            'abc"def123',
            "abc)def123",
            "tok1,tok2",
            "tok1;tok2",
            "***",
            "***,secret",
            ";secret",
            ",secret",
            ")secret",
            "S\\trejected",
            "S\\\\trejected",
            "S\u00a0rejected",
            "CustomScheme SECRETVALUE rejected",
            ";Custom SECRET",
        ]
    ),
    suffix=st.sampled_from(
        [
            "",
            " rejected",
            ", retrying",
            "; retrying",
            ') rejected',
            '" rejected',
            "&flag",
            "&tag[]=public",
            "&(x)",
            "&Bearer SECRET2",
            "&Bearer SECRET2&flag",
        ]
    ),
    rules=st.sampled_from(_URI_QUERY_RULE_SETS),
)
@settings(max_examples=250, deadline=None)
def test_uri_query_header_boundary_hypothesis_parity_and_fixed_point(
    name: str,
    prefix: str,
    key_quoted: bool,
    value: str,
    suffix: str,
    rules: tuple[str, ...],
) -> None:
    key = f'"{name}"' if key_quoted else name
    text = f"GET https://x/v1{prefix}{key}={value}{suffix}"

    out = tors.scrub_log_text(text, rules)

    owner = "auth_headers_strict" if "authorization" in name else "api_key_headers"
    owner_active = owner in rules
    if owner_active and value != "***":
        for marker in ("tok_secret", "secret", "def123", "tok1", "tok2"):
            assert marker not in out, (name, value, suffix, rules, out)
    if not owner_active and "token=secret" not in value:
        assert out == text, (name, value, suffix, rules, out)
    if (
        owner_active
        and value == "tok_secret"
        and suffix in (" rejected", ", retrying", "; retrying")
    ):
        marker = suffix.strip(",; ")
        if owner == "api_key_headers":
            if not key_quoted:
                assert marker in out, (name, suffix, rules, out)
        else:
            assert marker not in out, (name, suffix, rules, out)

    assert out == reference.reference_scrub_log_text(text, rules), (text, rules)
    assert tors.scrub_log_text(out, rules) == out, (text, rules, out)
    assert reference.reference_scrub_log_text(out, rules) == out, (text, rules, out)


_SCHEME_CORRELATION_RULE_SETS = (
    ("legacy", ("auth_headers",)),
    ("extended", ("auth_headers_extended",)),
    ("strict", ("auth_headers_strict",)),
    ("all", LOG_RULES_ALL),
)
_SCHEME_CORRELATION_TOKEN = "Bearer~2cfeea2142b1"
_SCHEME_CORRELATION_UNCHANGED_TAILS = (
    "",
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
)
_SCHEME_CORRELATION_GLUED_TAILS = (
    ("&hunter2secret", "&***"),
    (",hunter2secret", ",***"),
    (";hunter2secret", ";***"),
    (")hunter2secret", ")***"),
)
_SCHEME_CORRELATION_MALFORMED_TAILS = (
    " ::401",
    " : 401",
    " ::: 401",
    " :: 099",
    " :: 999",
    " :: 401SECRET",
    " :: 4010",
    " :: SECRETMARK42",
    ' :: "SECRETMARK42"',
    " : ) )SECRETMARK42",
    " :&&SECRETMARK42",
    " :: 401 : ) )SECRETMARK42",
    " :: 401)SECRETMARK42",
    ' :: 401"SECRETMARK42',
    " Bearer secret_token_123456",
    " github~0123456789ab&hunter2secret",
    " ***secret",
    " :: 401 Bearer secret_token_123456",
    " :: 401 github~0123456789ab&hunter2secret",
    " :: 401 ***secret",
    " :: 401, Bearer secret_token_123456",
    " :: 401; github~0123456789ab&hunter2secret",
    " :: 401, ***secret",
)
_SCHEME_CORRELATION_TAILS = (
    _SCHEME_CORRELATION_UNCHANGED_TAILS
    + tuple(tail for tail, _ in _SCHEME_CORRELATION_GLUED_TAILS)
    + (
        "::401",
        "secret",
        "github~0123456789ab&hunter2secret",
        "\\trejected",
    )
    + _SCHEME_CORRELATION_MALFORMED_TAILS
    + (
        " Cookie: sid=secret123",
        " :: 401 Cookie: sid=secret123",
        " :: 401, Cookie: sid=secret123",
    )
)
_SCHEME_CORRELATION_EXPLICIT_CASES: list[tuple[str, str, tuple[str, ...], str]] = []
for _rules_name, _rules in _SCHEME_CORRELATION_RULE_SETS:
    _SCHEME_CORRELATION_EXPLICIT_CASES.append(
        (
            f"{_rules_name}-literal-control",
            "Authorization: Bearer super_secret_token_987654321 :: 401",
            _rules,
            "Authorization: Bearer *** :: 401",
        )
    )
    _SCHEME_CORRELATION_EXPLICIT_CASES.append(
        (
            f"{_rules_name}-already-masked-status",
            "Authorization: Bearer *** :: 401",
            _rules,
            "Authorization: Bearer *** :: 401",
        )
    )
for _rules_name, _rules in (
    ("strict", ("auth_headers_strict",)),
    ("all", LOG_RULES_ALL),
):
    for _tail in _SCHEME_CORRELATION_UNCHANGED_TAILS:
        _text = f"Authorization: {_SCHEME_CORRELATION_TOKEN}{_tail}"
        _SCHEME_CORRELATION_EXPLICIT_CASES.append(
            (f"{_rules_name}-clean-{len(_SCHEME_CORRELATION_EXPLICIT_CASES)}", _text, _rules, _text)
        )
    for _tail, _masked in _SCHEME_CORRELATION_GLUED_TAILS:
        _text = f"Authorization: {_SCHEME_CORRELATION_TOKEN}{_tail}"
        _SCHEME_CORRELATION_EXPLICIT_CASES.append(
            (
                f"{_rules_name}-glued-{len(_SCHEME_CORRELATION_EXPLICIT_CASES)}",
                _text,
                _rules,
                f"Authorization: {_SCHEME_CORRELATION_TOKEN}{_masked}",
            )
        )
    for _tail in (
        "::401",
        "secret",
        "github~0123456789ab&hunter2secret",
        "\\trejected",
    ):
        _SCHEME_CORRELATION_EXPLICIT_CASES.append(
            (
                f"{_rules_name}-whole-{len(_SCHEME_CORRELATION_EXPLICIT_CASES)}",
                f"Authorization: {_SCHEME_CORRELATION_TOKEN}{_tail}",
                _rules,
                "Authorization: ***",
            )
        )
    for _tail in _SCHEME_CORRELATION_MALFORMED_TAILS:
        _SCHEME_CORRELATION_EXPLICIT_CASES.append(
            (
                f"{_rules_name}-malformed-{len(_SCHEME_CORRELATION_EXPLICIT_CASES)}",
                f"Authorization: {_SCHEME_CORRELATION_TOKEN}{_tail}",
                _rules,
                f"Authorization: {_SCHEME_CORRELATION_TOKEN} ***",
            )
        )
    _cookie_expected = (
        f"Authorization: {_SCHEME_CORRELATION_TOKEN} ***"
        if _rules_name == "strict"
        else f"Authorization: {_SCHEME_CORRELATION_TOKEN} Cookie: ***"
    )
    _SCHEME_CORRELATION_EXPLICIT_CASES.extend(
        [
            (
                f"{_rules_name}-status-cookie-anchor",
                f"Authorization: {_SCHEME_CORRELATION_TOKEN} :: 401 Cookie: sid=secret123",
                _rules,
                (
                    f"Authorization: {_SCHEME_CORRELATION_TOKEN} :: 401 Cookie: ***"
                    if _rules_name == "all"
                    else f"Authorization: {_SCHEME_CORRELATION_TOKEN} ***"
                ),
            ),
            (
                f"{_rules_name}-status-comma-cookie-anchor",
                f"Authorization: {_SCHEME_CORRELATION_TOKEN} :: 401, Cookie: sid=secret123",
                _rules,
                (
                    f"Authorization: {_SCHEME_CORRELATION_TOKEN} :: 401, Cookie: ***"
                    if _rules_name == "all"
                    else f"Authorization: {_SCHEME_CORRELATION_TOKEN} ***"
                ),
            ),
            (
                f"{_rules_name}-inactive-cookie-anchor",
                f"Authorization: {_SCHEME_CORRELATION_TOKEN} Cookie: sid=secret123",
                _rules,
                _cookie_expected,
            ),
            (
                f"{_rules_name}-non-scheme-aws",
                "Authorization: AKIA~0123456789ab aws_secret",
                _rules,
                "Authorization: AKIA~0123456789ab ***",
            ),
            (
                f"{_rules_name}-non-scheme-github",
                "Authorization: github~0123456789ab trailing",
                _rules,
                "Authorization: github~0123456789ab ***",
            ),
            (
                f"{_rules_name}-unemitted-basic",
                "Authorization: Basic~0123456789ab :: 401",
                _rules,
                "Authorization: ***",
            ),
            (
                f"{_rules_name}-unemitted-token",
                "Authorization: Token~0123456789ab :: 401",
                _rules,
                "Authorization: ***",
            ),
            (
                f"{_rules_name}-quoted-key",
                f'{{"Authorization": "{_SCHEME_CORRELATION_TOKEN} :: 401"}}',
                _rules,
                '{"Authorization": "***"}',
            ),
            (
                f"{_rules_name}-wrapper",
                f"curl -H 'Authorization: {_SCHEME_CORRELATION_TOKEN} :: 401' https://x",
                _rules,
                "curl -H 'Authorization: ***' https://x",
            ),
            (
                f"{_rules_name}-query-field",
                f"?authorization={_SCHEME_CORRELATION_TOKEN}&hunter2secret",
                _rules,
                f"?authorization={_SCHEME_CORRELATION_TOKEN}&hunter2secret",
            ),
        ]
    )


@pytest.mark.parametrize(
    ("text", "rules", "expected"),
    [
        (text, rules, expected)
        for _, text, rules, expected in _SCHEME_CORRELATION_EXPLICIT_CASES
    ],
    ids=[label for label, _, _, _ in _SCHEME_CORRELATION_EXPLICIT_CASES],
)
def test_scheme_collapsed_correlation_tails_match_the_cache_free_oracle(
    text: str, rules: tuple[str, ...], expected: str
) -> None:
    out = tors.scrub_log_text(text, rules)

    assert out == expected, (text, rules)
    assert reference.reference_scrub_log_text(text, rules) == expected, (text, rules)
    assert reference.reference_scrub_log_text_once(text, rules) == expected, (
        text,
        rules,
    )
    assert tors.scrub_log_text(out, rules) == out, (text, rules, out)
    assert reference.reference_scrub_log_text_once(out, rules) == out, (
        text,
        rules,
        out,
    )


@example(
    rules=("auth_headers",),
    header="Authorization",
    token_head="Bearer",
    tail="\\trejected",
    shape="json",
)
@given(
    rules=st.sampled_from([rules for _, rules in _SCHEME_CORRELATION_RULE_SETS]),
    header=st.sampled_from(
        ("Authorization", "authorization", "Proxy-Authorization", "proxy_authorization")
    ),
    token_head=st.sampled_from(
        ("Bearer", "bearer", "BEARER", "Basic", "Token", "AKIA", "github", "sk_live_")
    ),
    tail=st.sampled_from(_SCHEME_CORRELATION_TAILS),
    shape=st.sampled_from(("plain", "equals", "query", "json", "repr", "quoted-key", "wrapper")),
)
@settings(max_examples=400, deadline=None)
def test_scheme_collapsed_correlation_hypothesis_parity_and_fixed_point(
    rules: tuple[str, ...],
    header: str,
    token_head: str,
    tail: str,
    shape: str,
) -> None:
    pin_cases = {
        ("auth_headers",): (
            (
                "Authorization: Basic~0123456789ab status=401",
                "Authorization: ***",
                ("0123456789ab",),
            ),
            (
                '{"msg": "failed Authorization: Bearer~0123456789ab\\trejected", '
                '"ok": 1}',
                '{"msg": "failed Authorization: ***", "ok": 1}',
                ("0123456789ab",),
            ),
            (
                "Authorization: github~0123456789ab Bearer secret_token_123456",
                "Authorization: github~0123456789ab Bearer ***",
                ("secret_token_123456",),
            ),
        ),
        ("auth_headers_extended",): (
            (
                "Authorization: Basic~0123456789ab status=401",
                "Authorization: ***",
                ("0123456789ab",),
            ),
            (
                "Authorization: github~0123456789ab Bearer secret_token_123456",
                "Authorization: github~0123456789ab Bearer ***",
                ("secret_token_123456",),
            ),
        ),
        ("auth_headers_strict",): (
            (
                "Authorization: github~0123456789ab Bearer secret_token_123456",
                "Authorization: github~0123456789ab ***",
                ("secret_token_123456",),
            ),
        ),
        LOG_RULES_ALL: (
            (
                "Authorization: github~0123456789ab Bearer secret_token_123456",
                "Authorization: github~0123456789ab ***",
                ("secret_token_123456",),
            ),
        ),
    }
    for text, want, canaries in pin_cases[rules]:
        got = tors.scrub_log_text(text, rules)
        assert got == want, (text, rules, got)
        for canary in canaries:
            assert canary not in got, (text, rules, canary, got)
    token = f"{token_head}~0123456789ab"
    if shape == "plain":
        text = f"{header}: {token}{tail}"
    elif shape == "equals":
        text = f"{header}={token}{tail}"
    elif shape == "query":
        text = f"GET https://x/v1?{header}={token}{tail}"
    elif shape == "json":
        text = f'{{"msg": "failed {header}: {token}{tail}", "ok": 1}}'
    elif shape == "repr":
        text = f"Error('failed {header}: {token}{tail}')"
    elif shape == "quoted-key":
        text = f'{{"{header}": "{token}{tail}"}}'
    else:
        text = f"curl -H '{header}: {token}{tail}' https://x"

    out = tors.scrub_log_text(text, rules)
    new_behavior = _has_new_non_strict_auth_behavior(text, rules)
    reference_output = reference.reference_scrub_log_text(text, rules)
    if (
        out != reference_output
        and not new_behavior
        and "auth_headers_strict" not in rules
    ):
        new_behavior = _public_chain_has_new_non_strict_auth_behavior(text, rules)

    if "auth_headers_strict" in rules:
        scrubbed = out
        if tail in ("&next=1", "&hunter2secret") and shape in ("equals", "query"):
            assert tail in out, (text, rules, out)
        # `&` terminates only the URI-query or flattened query-frame value,
        # so a following non-credential `&hunter2secret` sibling legitimately
        # survives there. In every other frame the same bytes remain credential
        # tail material and must stay covered by the marker-absence assertion.
        if shape in ("equals", "query") and "&" in scrubbed:
            scrubbed = scrubbed.split("&", 1)[0]
        for marker in (
            "SECRETMARK42",
            "secret_token_123456",
            "hunter2secret",
            "secret123",
            "***secret",
        ):
            assert marker not in scrubbed, (text, rules, out)
        if (
            (shape in ("quoted-key", "wrapper") and tail != "")
            or token_head in ("Basic", "Token")
        ):
            assert token not in out, (text, rules, out)
    if rules == ("auth_headers",) and not any(
        marker in tail for marker in ("Bearer ", "secret", "github~", "***")
    ):
        if token in out:
            assert out == reference_output, (text, rules, out)
        else:
            assert token not in out, (text, rules, out)

    if new_behavior and "auth_headers_strict" not in rules:
        assert "***" in out, (text, rules, out)
        assert _span_intervals(text, rules), (text, rules)
    else:
        assert out == reference_output, (text, rules)
        assert reference.reference_scrub_log_text_once(text, rules) == out, (
            text,
            rules,
        )
    assert tors.scrub_log_text(out, rules) == out, (text, rules, out)
    assert reference.reference_scrub_log_text(out, rules) == out, (text, rules, out)


class TestUnknownSchemeClassifierAndOraclePins:
    def test_escaped_value_quote_classifier_and_exact_pin(self) -> None:
        text = r'\"Authorization\": \"CustomScheme "secret"\"'
        assert _has_new_non_strict_auth_behavior(text, ("auth_headers",))
        assert _has_new_non_strict_auth_behavior(text, ("auth_headers_extended",))
        assert _has_new_non_strict_auth_behavior(text, None)
        assert not _has_new_non_strict_auth_behavior(
            text, ("auth_headers_strict",)
        )
        assert not _has_new_non_strict_auth_behavior(text, LOG_RULES_ALL)
        for rules in (
            None,
            ("auth_headers",),
            ("auth_headers_extended",),
            ("auth_headers", "auth_headers_extended"),
        ):
            out = tors.scrub_log_text(text, rules)
            assert out == r'\"Authorization\": \"CustomScheme ***', rules
            assert _span_intervals(text, rules) == [(34, 44)], rules
            assert tors.scrub_log_text(out, rules) == out
        for rules in (("auth_headers_strict",), LOG_RULES_ALL):
            out = tors.scrub_log_text(text, rules)
            assert out == r'\"Authorization\": \"***', rules
            assert _span_intervals(text, rules) == [(21, 44)], rules
            assert reference_scrub_log_text(text, rules) == out, rules
            assert tors.scrub_log_text(out, rules) == out

    def test_unchanged_lane_classifier_false_positives_and_changed_controls(
        self,
    ) -> None:
        unchanged = [
            ("myauthorization: CustomScheme token=secret", ("auth_headers",)),
            (
                "X-Authorization: SSWS tok123",
                ("auth_headers_extended",),
            ),
            (
                "Authorization: CustomScheme token=secret status=200",
                LOG_RULES_ALL,
            ),
        ]
        for text, rules in unchanged:
            assert not _has_new_non_strict_auth_behavior(text, rules), (text, rules)
            out = tors.scrub_log_text(text, rules)
            assert out == reference_scrub_log_text(text, rules), (text, rules)
            assert reference_scrub_log_text_once(out, rules) == out, (text, rules)
            assert tors.scrub_log_text(out, rules) == out, (text, rules)
        assert _span_intervals(
            "myauthorization: CustomScheme token=secret",
            ("auth_headers",),
        ) == []
        assert _span_intervals(
            "X-Authorization: SSWS tok123",
            ("auth_headers_extended",),
        ) == []
        all_out = tors.scrub_log_text(
            "Authorization: CustomScheme token=secret status=200",
            LOG_RULES_ALL,
        )
        assert all_out == "Authorization: *** status=200"
        assert _span_intervals(
            "Authorization: CustomScheme token=secret status=200",
            LOG_RULES_ALL,
        ) == [(15, 40)]

        changed = [
            (
                "Authorization: CustomScheme token=secret status=200",
                ("auth_headers",),
            ),
            (
                "X-Authorization: CustomScheme SECRETMARK42",
                LOG_RULES_ALL,
            ),
            (r'\"Authorization\": \"CustomScheme "secret"\"', ("auth_headers",)),
        ]
        for text, rules in changed:
            assert _has_new_non_strict_auth_behavior(text, rules), (text, rules)
            out = tors.scrub_log_text(text, rules)
            assert tors.scrub_log_text(out, rules) == out, (text, rules)

    def test_redacted_legacy_anchor_oracle_pins_are_deletion_sensitive(self) -> None:
        cases = [
            ("Authorization: Bearer Authorization=***", "Authorization: Bearer Authorization=***"),
            (
                'Authorization: Bearer Authorization="***"',
                'Authorization: Bearer Authorization="***"',
            ),
            (
                "Authorization: Bearer Authorization='***'",
                "Authorization: Bearer Authorization='***'",
            ),
            (
                "Authorization: Bearer Authorization=***' next",
                "Authorization: Bearer Authorization=***' next",
            ),
            (
                "?authorization=Bearer Authorization=***&next=1",
                "?authorization=Bearer Authorization=***&next=1",
            ),
            (
                "authorization=Bearer Authorization=***&next=1",
                "authorization=Bearer Authorization=***&next=1",
            ),
            (
                "Authorization=Basic dXNlcjpwYXNz,Authorization=***",
                "Authorization=Basic ***,Authorization=***",
            ),
        ]
        for text, expected in cases:
            for rules in (("auth_headers",), None):
                got = tors.scrub_log_text(text, rules)
                assert got == expected, (text, rules, got)
                assert reference_scrub_log_text(text, rules) == expected, (
                    text,
                    rules,
                )
                assert tors.scrub_log_text(got, rules) == got, (text, rules)
        assert _span_intervals(
            "Authorization=Basic dXNlcjpwYXNz,Authorization=***",
            ("auth_headers",),
        ) == [(20, 32)]

"""``tors.CompiledRedactor`` and ``tors.CompiledKeyMatcher``: the declarative,
zero-regex redaction engine and the sensitive-key matcher.

Two things are pinned here, and both matter:

* **Behaviour of each declared surface** — every rule kind, every validator,
  every replacement mode, every staging slot, every scan method, and every
  safety budget, asserted by observable output (never by internals).
* **Parity with the four consumer oracles** this engine exists to replace
  (TaskQ, Warden, Cennan, WFA), transcribed from their Python ``re`` chains
  into the engine's vocabulary with no ``re`` anywhere: each golden is the
  consumer's own documented input/output shape, so the test proves the
  engine can express what the hand-rolled pipelines express.

The fail-closed properties get their own cells: an allowlisted or
validator-rejected high-priority candidate can never suppress a secret it
overlaps, a partial overlap merges into a union that leaves no fragment in
clear, and a token replacement digests the whole union.
"""

from __future__ import annotations

import ast
import functools
import hashlib
import inspect
import json
import re
import sys
import unicodedata
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Literal, get_type_hints

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

import tors
from scrub_support import (
    API_KEY_HEADER_NAMES,
    AUTH_HEADER_NAMES,
    CRED_PARAM_NAMES,
    CRED_PARAM_NAMES_EXTENDED,
    OAUTH_KEY_NAMES,
    assert_fixed_point,
    assert_one_round_stable,
    assert_span_splice,
    one_round_redactor,
)

DEFAULT_SALT = "tors/compiled_redactor/v1"
ESCAPED_JSON = json.dumps(json.dumps({"password": "secret"}))[1:-1]
# The medical-record-number value class: alnum plus the dash.
MRN_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-"


def digest(salt: str, matched: str) -> str:
    """The engine's token digest: 12 lowercase hex of sha256(salt + match)."""
    return hashlib.sha256((salt + matched).encode()).hexdigest()[:12]


# --- the direct mapping schema: kinds --------------------------------------


def test_prefix_rule_matches_a_marker_plus_a_bounded_tail() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "sk", "prefixes": ["sk-", "pk-"], "min_tail": 4}]
    )
    assert redactor.scrub("account=sk-abc12345 end") == "account=*** end"
    assert redactor.scrub("ask-abc12345") == "ask-abc12345"
    assert redactor.scrub("sk-abc") == "sk-abc"
    # A maximal tail consumes the whole class run; max_tail bounds it.
    bounded = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "sk",
                "prefixes": ["sk-"],
                "min_tail": 4,
                "max_tail": 6,
                "right_boundary": "none",
            }
        ]
    )
    assert bounded.scrub("sk-abcdefghij") == "***ghij"


def test_prefix_rule_tries_a_shorter_prefix_when_the_longest_cannot_match() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "token",
                "prefixes": ["x", "x1"],
                "min_tail": 3,
                "tail_charset": "digits",
                "left_boundary": "none",
            }
        ]
    )

    # Leftmost-longest selects `x1`, whose two-digit tail is too short. The
    # configured `x` + `123` candidate is valid and must not disappear.
    assert redactor.scrub("x123") == "***"


def test_segment_rule_matches_a_bounded_sequence() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "path",
                "segments": [
                    {"kind": "literal", "value": "/"},
                    {"kind": "delimited", "delim": "/", "charset": "path_seg"},
                ],
                "left_boundary": {"exclude": {"chars": ":/"}},
                "right_boundary": "none",
            }
        ]
    )
    assert redactor.scrub("file /var/app/x.py here") == "file *** here"
    assert redactor.scrub("https://host/v1/x") == "https://host***"


def test_context_rule_matches_a_trigger_a_separator_and_a_value() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "context",
                "name": "mrn",
                "phrases": ["mrn", "medical record no"],
                "value_segments": [
                    {"kind": "run", "charset": {"chars": "0123456789AB-"}, "min": 6, "max": 10}
                ],
            }
        ]
    )
    assert redactor.scrub("mrn 12345678") == "mrn ***"
    assert redactor.scrub("medical record no: AB-12345") == "medical record no: ***"
    assert redactor.scrub("mrn 123") == "mrn 123"
    # The separator is required: an identifier that merely starts with the
    # trigger is not a context.
    assert redactor.scrub("mrn12345678") == "mrn12345678"


def test_context_separator_budget_is_enforced_in_bytes_not_steps() -> None:
    rule = {
        "kind": "context",
        "name": "field",
        "phrases": ["id"],
        "sep_chars": "é",
        "value_segments": [{"kind": "run", "charset": "digits", "min": 3}],
    }

    # `é` is two UTF-8 bytes: it fits a two-byte budget, not a one-byte one.
    assert tors.CompiledRedactor([{**rule, "max_sep_bytes": 1}]).scrub("idé123") == "idé123"
    assert tors.CompiledRedactor([{**rule, "max_sep_bytes": 2}]).scrub("idé123") == "idé***"


def test_kv_rule_matches_key_value_with_anchors_quotes_and_spaces() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "kv",
                "name": "creds",
                "keys": ["password", "api-key"],
                "anchors": ["query", "conninfo"],
            }
        ]
    )
    assert redactor.scrub("?password=hunter2&ok=1") == "?password=***&ok=1"
    assert redactor.scrub("api-key=abc;password=def") == "api-key=***;password=***"
    assert redactor.scrub("nopassword=abc") == "nopassword=abc"
    spaced = tors.CompiledRedactor(
        [
            {
                "kind": "kv",
                "name": "creds",
                "keys": ["pwd"],
                "anchors": ["conninfo"],
                "allow_spaces": True,
                "quote_modes": ["libpq_single", "double"],
            }
        ]
    )
    assert spaced.scrub("host=db pwd = 'my''pass'") == "host=db pwd = '***'"
    assert spaced.scrub('pwd = "secret"') == 'pwd = "***"'
    # preserve_key=False replaces the whole `key=value` span.
    whole = tors.CompiledRedactor(
        [{"kind": "kv", "name": "creds", "keys": ["token"], "preserve_key": False}]
    )
    assert whole.scrub("?token=abc&x=1") == "?***&x=1"


def test_kv_combined_quote_modes_cannot_leave_a_doubled_quote_tail() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "kv",
                "name": "password",
                "keys": ["password"],
                "anchors": ["conninfo"],
                "quote_modes": ["single", "libpq_single"],
            }
        ]
    )

    assert redactor.scrub("password='my''secret'") == "password='***'"


def test_kv_preserves_the_quote_framing_of_the_value_it_masks() -> None:
    """One `kv` rule covers every framing: the credentials are written
    between the quotes, so the quotes (and the key, delimiter, and spacing)
    survive the mask."""
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "secret",
                ["password", "pwd", "token"],
                key_match="substring",
                anchors=[],
                allow_spaces=True,
                quote_modes=[
                    "single",
                    "double",
                    "json_escaped",
                    "libpq_single",
                    "unquoted",
                ],
            )
        ]
    )

    assert redactor.scrub('{"password": "secret"}') == '{"password": "***"}'
    assert redactor.scrub("{'password': 'secret'}") == "{'password': '***'}"
    assert redactor.scrub(r'\"password\": \"secret\"') == r'\"password\": \"***\"'
    assert redactor.scrub(r"\'password\': \'secret\'") == r"\'password\': \'***\'"
    assert redactor.scrub("pwd = 'my''pass'") == "pwd = '***'"
    assert redactor.scrub("?token=abc") == "?token=***"

    # An empty quoted value is not a credential: nothing fires, and the
    # identity object comes back unchanged.
    for text in (
        '{"password": ""}',
        "{'password': ''}",
        r'\"password\": \"\"',
        r"\'password\': \'\'",
        "pwd = ''",
        "?token=",
    ):
        assert redactor.scrub(text) is text, text
        assert not redactor.contains(text)
        assert redactor.find_spans(text) == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            json.dumps({"password": 'se"cret\\'}),
            json.dumps({"password": "***"}),
        ),
        (
            repr({"password": "se'\"cret\\"}),
            repr({"password": "***"}),
        ),
        (r"password = 'my\'pass'", "password = '***'"),
    ],
    ids=["json", "repr", "libpq-escape"],
)
def test_kv_quoted_values_do_not_close_on_escaped_quotes(text: str, expected: str) -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "password",
                ["password"],
                anchors=[],
                allow_spaces=True,
                quote_modes=["single", "double", "libpq_single"],
            )
        ]
    )

    assert redactor.scrub(text) == expected


def test_kv_replacements_target_the_unquoted_value() -> None:
    text = '{"password": "secret"}'
    masked = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "password",
                ["password"],
                anchors=["json"],
                allow_spaces=True,
                replace=tors.Replace.mask_capture("###"),
            )
        ]
    )
    assert masked.scrub(text) == '{"password": "###"}'

    whole = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "password",
                ["password"],
                anchors=["json"],
                allow_spaces=True,
                preserve_key=False,
            )
        ]
    )
    # preserve_key=False replaces the whole pair; the byte before it is the
    # key's own opening quote, which the span does not include.
    assert whole.scrub(text) == '{"***}'

    templated = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "password",
                ["password"],
                anchors=["json"],
                allow_spaces=True,
                replace=tors.Replace.template("[{rule}]"),
            )
        ]
    )
    assert templated.scrub(text) == '{"password": "[password]"}'

    tokenized = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "password",
                ["password"],
                anchors=["json"],
                allow_spaces=True,
                replace=tors.Replace.token(),
            )
        ]
    )
    assert tokenized.scrub(text) == f'{{"password": "~{digest(DEFAULT_SALT, "secret")}"}}'

    dropped = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "password",
                ["password"],
                anchors=["json"],
                allow_spaces=True,
                replace=tors.Replace.drop(),
            )
        ]
    )
    assert dropped.scrub(text) == '{"}'


def test_kv_validators_and_allowlists_read_the_unquoted_value() -> None:
    geo = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "loc",
                ["loc"],
                anchors=["json"],
                allow_spaces=True,
                quote_modes=["double"],
                validator="geo_coordinates",
            )
        ]
    )
    assert (
        geo.scrub('{"loc": "37.7749, -122.4194"}') == '{"loc": "***"}'
    )
    near_miss = '{"loc": "95.1234, 10.1234"}'
    assert geo.scrub(near_miss) is near_miss

    exempt = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "password",
                ["password"],
                anchors=["json"],
                allow_spaces=True,
                allow_exact=["dummy"],
                allow_prefixes=["vault:"],
            )
        ]
    )
    for text in ('{"password": "dummy"}', '{"password": "vault:secret"}'):
        assert exempt.scrub(text) is text
    # A full-span allowlist entry is not this unquoted value, so the old
    # spelling does not exempt this pair.
    full_span = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "password",
                ["password"],
                anchors=["json"],
                allow_spaces=True,
                allow_prefixes=["password=vault:"],
            )
        ]
    )
    assert (
        full_span.scrub('{"password": "vault:secret"}')
        == '{"password": "***"}'
    )


@pytest.mark.parametrize(
    ("text", "quote_modes", "expected"),
    [
        ('{"password":"secret"}', ["double"], '{"password":"***"}'),
        ('{"password" : "secret"}', ["double"], '{"password" : "***"}'),
        ("{'password':'secret'}", ["single"], "{'password':'***'}"),
        (
            ESCAPED_JSON,
            ["json_escaped"],
            ESCAPED_JSON.replace('\\"secret\\"', '\\"***\\"'),
        ),
    ],
    ids=["json", "json-with-spaces", "single-quoted", "escaped-json"],
)
def test_kv_json_anchor_reads_quoted_keys_and_values(
    text: str, quote_modes: list[str], expected: str
) -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "kv",
                "name": "password",
                "keys": ["password"],
                "anchors": ["json"],
                "allow_spaces": True,
                "quote_modes": quote_modes,
            }
        ]
    )

    assert redactor.scrub(text) == expected


@pytest.mark.parametrize("value", ['a"b', "a\\b", 'a\\"b'], ids=["quote", "backslash", "both"])
def test_kv_escaped_json_value_does_not_close_on_an_inner_escaped_quote(value: str) -> None:
    payload = json.dumps({"password": value})
    text = json.dumps(payload)[1:-1]
    encoded_value = json.dumps(json.dumps(value))[1:-1]
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "kv",
                "name": "password",
                "keys": ["password"],
                "anchors": ["json"],
                "allow_spaces": True,
                "quote_modes": ["json_escaped"],
            }
        ]
    )

    assert redactor.scrub(text) == text.replace(encoded_value, '\\"***\\"')


@given(st.text(alphabet=st.sampled_from(["\\", '"', "a", "\n", "é"]), max_size=24))
@settings(max_examples=300, deadline=None, derandomize=True)
def test_kv_escaped_json_value_escape_parity_matches_json(value: str) -> None:
    payload = json.dumps({"password": value})
    text = json.dumps(payload)[1:-1]
    encoded_value = json.dumps(json.dumps(value))[1:-1]
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "kv",
                "name": "password",
                "keys": ["password"],
                "anchors": ["json"],
                "allow_spaces": True,
                "quote_modes": ["json_escaped"],
            }
        ]
    )

    assert redactor.scrub(text) == (
        text if value == "" else text.replace(encoded_value, '\\"***\\"')
    )


@given(st.text(alphabet=st.sampled_from(["\\", "'", "a", "\n", "é"]), max_size=24))
@settings(max_examples=300, deadline=None, derandomize=True)
def test_kv_escaped_repr_value_escape_parity_matches_python(value: str) -> None:
    # A double quote makes Python's repr choose single-quote framing even
    # when the value also contains single quotes. The second repr supplies
    # the escaped-outer representation without hand-encoding the test case.
    value = '"' + value
    payload = repr({"password": value})
    text = repr(payload)[1:-1]
    encoded_value = repr(repr(value))[1:-1]
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "kv",
                "name": "password",
                "keys": ["password"],
                "anchors": ["json"],
                "allow_spaces": True,
                "quote_modes": ["json_escaped"],
            }
        ]
    )

    assert r"\'password\'" in text
    assert redactor.scrub(text) == text.replace(encoded_value, "\\'***\\'")


@pytest.mark.parametrize("key_match", ["segment", "substring"])
@pytest.mark.parametrize(
    ("anchor", "text", "expected", "rejected"),
    [
        (
            "query",
            "?api_key=1",
            "?api_key=***",
            ("foo api_key=1", "!api_key=1"),
        ),
        (
            "conninfo",
            "api_key=1",
            "api_key=***",
            ("?api_key=1", '{"api_key": "1"}'),
        ),
        (
            "conninfo",
            "host=db api_key=1",
            "host=db api_key=***",
            (),
        ),
        (
            "json",
            '{"api_key": "1"}',
            '{"api_key": "***"}',
            ("?api_key=1", 'api_key": "1"', '"not api_key": "1"'),
        ),
        (
            "json",
            r"\"api_key\": \"1\"",
            r"\"api_key\": \"***\"",
            (),
        ),
        (
            "header",
            "x-api-key: 1",
            "x-api-key: ***",
            ("?x-api-key=1", '"x-api-key": "1"'),
        ),
        (
            "header",
            "Host: a\nx-api-key: 1",
            "Host: a\nx-api-key: ***",
            (),
        ),
    ],
    ids=[
        "query",
        "conninfo-bare",
        "conninfo-spaced",
        "json",
        "json-escaped",
        "header-bare",
        "header-multiline",
    ],
)
def test_kv_anchors_evaluate_at_enclosing_key_token_start(
    key_match: str,
    anchor: str,
    text: str,
    expected: str,
    rejected: tuple[str, ...],
) -> None:
    quote_modes = ["single", "double", "json_escaped", "unquoted"]
    anchored = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "k",
                ["key"],
                key_match=key_match,
                anchors=[anchor],
                allow_spaces=True,
                quote_modes=quote_modes,
            )
        ]
    )
    unanchored = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "k",
                ["key"],
                key_match=key_match,
                anchors=[],
                allow_spaces=True,
                quote_modes=quote_modes,
            )
        ]
    )
    assert anchored.scrub(text) == expected
    assert anchored.scrub(text) == unanchored.scrub(text)
    for bad in rejected:
        assert anchored.scrub(bad) is bad


def test_kv_anchors_preserve_key_match_boundary_and_span_geometry() -> None:
    sub = tors.CompiledRedactor(
        [tors.Rule.kv("k", ["key"], key_match="substring", anchors=["query"], allow_spaces=True)]
    )
    seg = tors.CompiledRedactor(
        [tors.Rule.kv("k", ["key"], key_match="segment", anchors=["query"], allow_spaces=True)]
    )
    exact = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "k",
                ["key"],
                key_match="exact",
                anchors=["query", "json"],
                allow_spaces=True,
            )
        ]
    )
    assert sub.scrub("?mykey=1") == "?mykey=***"
    assert seg.scrub("?mykey=1") == "?mykey=1"
    assert exact.scrub("?key=1") == "?key=***"
    assert exact.scrub("?api_key=1") == "?api_key=1"
    assert exact.scrub('{"key": "1"}') == '{"key": "***"}'
    assert exact.scrub('{"api_key": "1"}') == '{"api_key": "1"}'

    drop_anchored = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "k",
                ["key"],
                key_match="substring",
                anchors=["query"],
                preserve_key=False,
            )
        ]
    )
    drop_unanchored = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "k",
                ["key"],
                key_match="substring",
                anchors=[],
                preserve_key=False,
            )
        ]
    )
    assert drop_anchored.scrub("?api_key=1") == "?api_***"
    assert drop_anchored.scrub("?api_key=1") == drop_unanchored.scrub("?api_key=1")
    assert drop_anchored.find_spans("?api_key=1") == drop_unanchored.find_spans("?api_key=1")

    dropped = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "k",
                ["key"],
                key_match="substring",
                anchors=["query"],
                replace=tors.Replace.drop(),
            )
        ]
    )
    assert dropped.scrub("?api_key=1") == "?api_"


def test_kv_substring_matches_prefix_middle_and_suffix_keys() -> None:
    keys = ["auth", "password", "key"]
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "creds",
                keys,
                key_match="substring",
                anchors=["query", "conninfo", "json", "header"],
                allow_spaces=True,
                quote_modes=["single", "double", "json_escaped", "unquoted"],
            )
        ]
    )
    matcher = tors.CompiledKeyMatcher(keys, match_mode="substring")

    # Prefix, middle, and suffix offsets inside the enclosing key token all
    # agree with CompiledKeyMatcher(match_mode="substring").
    for key_name in (
        "auth_foo",
        "password_hash",
        "keyspace",
        "my_auth_bar",
        "my_password_v2",
        "user_key",
    ):
        assert matcher.is_sensitive(key_name) is True
        assert redactor.scrub(f"{key_name}=SuperSecretPw") == f"{key_name}=***"
        assert redactor.scrub(f"?{key_name}=SuperSecretPw") == f"?{key_name}=***"
        assert (
            redactor.scrub(f'{{"{key_name}": "SuperSecretPw"}}')
            == f'{{"{key_name}": "***"}}'
        )
        assert redactor.scrub(f"{key_name}: SuperSecretPw") == f"{key_name}: ***"

    # An earlier token containing a stem must not leak into an unrelated key.
    for untouched in (
        "auth foo=SuperSecretPw",
        "password other=SuperSecretPw",
        '{"note": "keyspace", "other": "SuperSecretPw"}',
    ):
        assert redactor.scrub(untouched) == untouched

    json_only = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "creds",
                keys,
                key_match="substring",
                anchors=["json"],
                allow_spaces=True,
                quote_modes=["double"],
            )
        ]
    )
    assert json_only.scrub('{"not keyspace": "SuperSecretPw"}') == (
        '{"not keyspace": "SuperSecretPw"}'
    )

    # preserve_key=False and Replace.drop() start at the earliest-longest
    # matched stem inside the enclosing key token.
    drop_key = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "k",
                ["key", "api_key"],
                key_match="substring",
                anchors=["query"],
                preserve_key=False,
            )
        ]
    )
    assert drop_key.scrub("?keyspace=SuperSecretPw") == "?***"
    assert drop_key.scrub("?my_keyspace=SuperSecretPw") == "?my_***"
    assert drop_key.scrub("?my_api_key_v2=SuperSecretPw") == "?my_***"

    dropped = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "k",
                ["key"],
                key_match="substring",
                anchors=["query"],
                replace=tors.Replace.drop(),
            )
        ]
    )
    assert dropped.scrub("?keyspace=SuperSecretPw") == "?"
    assert dropped.scrub("?my_keyspace=SuperSecretPw") == "?my_"

    # Allowlists, validators, and case sensitivity stay intact.
    filtered = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "k",
                ["Auth"],
                key_match="substring",
                anchors=["query"],
                case_insensitive=False,
                allow_exact=["public1"],
                validator="has_digit",
            )
        ]
    )
    assert (
        filtered.scrub("?auth_foo=secret9&Auth_ok=public1&Auth_plain=nodigits&Auth_bar=secret9")
        == "?auth_foo=secret9&Auth_ok=public1&Auth_plain=nodigits&Auth_bar=***"
    )


def test_kv_anchor_compound_keys_honour_allowlists_and_resume() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "k",
                ["key"],
                key_match="substring",
                anchors=["query"],
                allow_exact=["safe"],
            )
        ]
    )

    assert redactor.scrub("?api_key=safe&other_key=secret") == "?api_key=safe&other_key=***"
    assert redactor.scrub("?api_key=secret") == "?api_key=***"


def test_kv_anchors_cross_custom_segment_separators_but_stay_ascii_scoped() -> None:
    """A `segment` key path joined by a custom separator is one token for
    anchoring, while a non-ASCII prefix stays outside the ASCII token
    contract."""
    seg = tors.CompiledRedactor(
        [tors.Rule.kv("k", ["key"], key_match="segment", separators="/", anchors=["query"])]
    )
    seg_unanchored = tors.CompiledRedactor(
        [tors.Rule.kv("k", ["key"], key_match="segment", separators="/", anchors=[])]
    )
    assert seg.scrub("?foo/key=1") == "?foo/key=***"
    assert seg.scrub("?foo/key=1") == seg_unanchored.scrub("?foo/key=1")
    url = "https://host/api/key=1"
    assert seg.scrub(url) is url

    # The token walk is ASCII, so a non-ASCII prefix is outside the anchor
    # contract: the anchored rule leaves it alone, the unanchored one masks.
    json_anchored = tors.CompiledRedactor(
        [tors.Rule.kv("k", ["key"], key_match="segment", anchors=["json"], allow_spaces=True)]
    )
    json_unanchored = tors.CompiledRedactor(
        [tors.Rule.kv("k", ["key"], key_match="segment", anchors=[], allow_spaces=True)]
    )
    non_ascii = '{"clé_api_key": "1"}'
    assert json_anchored.scrub(non_ascii) is non_ascii
    assert json_unanchored.scrub(non_ascii) == '{"clé_api_key": "***"}'


@given(
    key_match=st.sampled_from(["segment", "substring"]),
    preserve_key=st.booleans(),
    slash_sep=st.booleans(),
    prefix=st.lists(
        st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789"), min_size=1, max_size=6
    ).map("".join),
    anchor=st.sampled_from(["query", "conninfo", "json", "json_escaped", "header"]),
)
@settings(max_examples=200, deadline=None, derandomize=True)
def test_kv_anchors_judge_a_constructed_framing_at_the_token_start(
    key_match: str,
    preserve_key: bool,
    slash_sep: bool,
    prefix: str,
    anchor: str,
) -> None:
    """Every framing built here either must anchor the compound token or must
    not, by construction, so the assertion needs no copy of the anchor
    predicates or of the token walk."""
    separators = "/" if slash_sep and key_match == "segment" else "._-"
    compound = f"{prefix}{separators[0]}key"
    quote_modes = (
        ("json_escaped",) if anchor == "json_escaped" else ("single", "double", "unquoted")
    )
    anchor_kind, valid, invalid = {
        "query": (
            "query",
            f"?{compound}=s3cr3t",
            f"bar {compound}=s3cr3t",
        ),
        "conninfo": (
            "conninfo",
            f"x {compound}=s3cr3t",
            f"@{compound}=s3cr3t",
        ),
        "json": ("json", f'{{"{compound}": "s3cr3t"}}', f'{compound}: "s3cr3t"'),
        "json_escaped": (
            "json",
            f'\\"{compound}\\": \\"s3cr3t\\"',
            f'{compound}: \\"s3cr3t\\"',
        ),
        "header": ("header", f"{compound}: s3cr3t", f"?{compound}: s3cr3t"),
    }[anchor]
    rule = {
        "key_match": key_match,
        "separators": separators,
        "allow_spaces": True,
        "quote_modes": quote_modes,
        "preserve_key": preserve_key,
    }
    anchored = tors.CompiledRedactor([tors.Rule.kv("k", ["key"], anchors=[anchor_kind], **rule)])
    unanchored = tors.CompiledRedactor([tors.Rule.kv("k", ["key"], anchors=[], **rule)])

    # The construction really is a match: without anchors the value masks.
    assert "s3cr3t" not in unanchored.scrub(valid)
    assert anchored.scrub(valid) == unanchored.scrub(valid)
    assert anchored.find_spans(valid) == unanchored.find_spans(valid)

    # The framing is outside this anchor, so the pair stays untouched.
    assert anchored.scrub(invalid) == invalid
    assert anchored.find_spans(invalid) == []


@pytest.mark.parametrize("key_match", ["segment", "substring"])
def test_kv_anchor_matches_survive_folding_and_reporting(key_match: str) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.kv("k", ["key"], key_match=key_match, anchors=["query"])]
    )
    text = "?ａｐｉ_key=secret"

    assert redactor.scrub_folded(text) == "?ａｐｉ_key=***"
    assert redactor.contains("?api_key=secret")
    report = redactor.scrub_report("?api_key=secret")
    assert report["text"] == "?api_key=***"
    assert report["counts"] == {"k": 1}
    assert report["spans"] == [{"start": 5, "end": 15, "rule": "k", "label": "k"}]


def test_builtin_rule_invokes_each_namespace_atomically() -> None:
    log = tors.CompiledRedactor([{"kind": "builtin", "name": "u", "builtin": "log:uri_userinfo"}])
    assert log.scrub("postgres://u:pw@h/db") == "postgres://u:***@h/db"
    secret = tors.CompiledRedactor(
        [{"kind": "builtin", "name": "sg", "builtin": "secret:sendgrid_key"}]
    )
    key = "SG." + "B" * 22 + "." + "C" * 43
    assert secret.scrub(f"key={key}") == "key=***"
    pii = tors.CompiledRedactor(
        [{"kind": "builtin", "name": "email", "builtin": "pii:contact_email"}]
    )
    assert pii.scrub("mail a@b.com now") == "mail *** now"
    # Every documented namespace rule name is accepted.
    for name in tors.LOG_RULES_ALL:
        tors.CompiledRedactor([{"kind": "builtin", "name": "x", "builtin": f"log:{name}"}])
    for name in tors.SECRET_RULES_ALL:
        tors.CompiledRedactor([{"kind": "builtin", "name": "x", "builtin": f"secret:{name}"}])
    for name in tors.PII_RULES_ALL:
        tors.CompiledRedactor([{"kind": "builtin", "name": "x", "builtin": f"pii:{name}"}])
    with pytest.raises(ValueError, match="builtin"):
        tors.CompiledRedactor([{"kind": "builtin", "name": "x", "builtin": "log:nope"}])
    with pytest.raises(ValueError, match="builtin"):
        tors.CompiledRedactor([{"kind": "builtin", "name": "x", "builtin": "nope:x"}])


@pytest.mark.parametrize(
    ("spec", "text", "expected"),
    [
        ("log:default", "https://u:pw@h?token=x", "https://u:***@h?token=***"),
        ("log:all", "Bearer status-secret", "Bearer ***"),
        ("secret:default", "key AKIAABCDEFGHIJKLMNOP", "key ***"),
        (
            "secret:all",
            "commit 0123456789abcdef0123456789abcdef01234567",
            "commit ***",
        ),
        ("pii:default", "mail a@b.co now", "mail *** now"),
        ("pii:structured", "card 4111111111111111", "card ***"),
        ("pii:all", "mail a@b.co card 4111111111111111", "mail *** card ***"),
    ],
)
def test_builtin_presets_redact_their_family_as_one_rule(
    spec: str, text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("family", spec, label="family label")]
    )
    # A preset is ONE rule against the rule budget, and every match carries its
    # caller-supplied identity.
    assert len(redactor) == 1
    report = redactor.scrub_report(text)
    assert report["text"] == expected
    assert report["counts"] == {"family": len(report["spans"])}
    assert all(
        span["rule"] == "family" and span["label"] == "family label"
        for span in report["spans"]
    )


def test_a_builtin_preset_counts_once_against_the_rule_budget() -> None:
    # A preset is one rule, so the 256-rule budget is measured in selected
    # families, not in the rules each family expands to.
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin(f"r{index}", "log:default") for index in range(256)]
    )
    assert len(redactor) == 256
    with pytest.raises(ValueError, match="at most 256"):
        tors.CompiledRedactor(
            [tors.Rule.builtin(f"r{index}", "log:default") for index in range(257)]
        )


@pytest.mark.parametrize("spec", ["log:api_key_headers", "log:all"])
@pytest.mark.parametrize(
    ("text", "expected", "spans"),
    [
        # A whole comma-OWS list is one credential, so the trailing logfmt
        # field survives one span.
        ("x-api-key: k1, k2 request_id=abc", "x-api-key: *** request_id=abc", [(11, 17)]),
        # An empty element and an already-redacted prefix stay, and only the
        # unredacted element masks.
        ("x-api-key: ***, , k2", "x-api-key: ***, , ***", [(18, 20)]),
        # A compact second comma keeps the original pre-comma span geometry.
        ("x-api-key: k1, , request_id=abc", "x-api-key: ***, request_id=abc", [(11, 15)]),
    ],
)
def test_a_compiled_api_key_lane_masks_a_comma_ows_list(
    spec: str, text: str, expected: str, spans: list[tuple[int, int]]
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("keys", spec)])
    reported = [
        {"start": start, "end": end, "rule": "keys", "label": "keys"}
        for start, end in spans
    ]
    assert redactor.scrub(text) == expected
    assert redactor.find_spans(text) == reported
    assert redactor.scrub_report(text) == {
        "text": expected,
        "counts": {"keys": len(spans)},
        "spans": reported,
    }
    # The compiled lane leaves its own output alone, so a second pass is a no-op.
    assert redactor.scrub(expected) == expected
    assert redactor.find_spans(expected) == []


@pytest.mark.parametrize("spec", ["log:api_key_headers", "log:all"])
@pytest.mark.parametrize(
    ("text", "expected", "start", "end"),
    [
        (
            "x-api-key: public-abc, private-secret request_id=abc",
            "x-api-key: public-abc, *** request_id=abc",
            23,
            37,
        ),
        (
            "x-api-key: public-abc, , ***, private-secret request_id=abc",
            "x-api-key: public-abc, , ***, *** request_id=abc",
            30,
            44,
        ),
        (
            "x-api-key: public-a, public-b, private-secret request_id=abc",
            "x-api-key: public-a, public-b, *** request_id=abc",
            31,
            45,
        ),
        (
            "x-api-key: public-a, *** , private-secret request_id=abc",
            "x-api-key: public-a, *** , *** request_id=abc",
            27,
            41,
        ),
    ],
)
def test_an_api_key_prefix_allowlist_does_not_exempt_later_list_elements(
    spec: str, text: str, expected: str, start: int, end: int
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("keys", spec, allow_prefixes=["public-"])]
    )
    reported = [{"start": start, "end": end, "rule": "keys", "label": "keys"}]

    assert redactor.scrub(text) == expected
    assert redactor.contains(text) is True
    assert redactor.find_spans(text) == reported
    assert redactor.scrub_report(text) == {
        "text": expected,
        "counts": {"keys": 1},
        "spans": reported,
    }
    assert redactor.scrub(expected) == expected
    assert redactor.contains(expected) is False


@pytest.mark.parametrize("spec", ["log:api_key_headers", "log:all"])
def test_an_api_key_allowlist_preserves_an_escaped_comma_inside_an_element(spec: str) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("keys", spec, allow_prefixes=["public-"])]
    )
    text = r"x-api-key: public-a\,private-secret request_id=abc"

    assert redactor.scrub(text) == text
    assert redactor.contains(text) is False
    assert redactor.find_spans(text) == []


@pytest.mark.parametrize("spec", ["log:api_key_headers", "log:all"])
def test_an_api_key_exact_allowlist_stays_atomic_while_prefixes_split_elements(
    spec: str,
) -> None:
    text = "x-api-key: public-abc, private-secret request_id=abc"

    # Whole-list allow_exact stays atomic, even when allow_prefixes also matches.
    for allow_prefixes in ([], ["public-"]):
        atomic = tors.CompiledRedactor(
            [
                tors.Rule.builtin(
                    "keys",
                    spec,
                    allow_exact=["public-abc, private-secret"],
                    allow_prefixes=allow_prefixes,
                )
            ]
        )
        assert atomic.scrub(text) == text
        assert atomic.contains(text) is False
        assert atomic.find_spans(text) == []

    # A single-element allow_exact does not match the whole list, so the list masks whole.
    single = tors.CompiledRedactor(
        [tors.Rule.builtin("keys", spec, allow_exact=["public-abc"])]
    )
    assert single.scrub(text) == "x-api-key: *** request_id=abc"
    assert single.find_spans(text) == [
        {"start": 11, "end": 37, "rule": "keys", "label": "keys"}
    ]

    # Mixed allow_prefixes + allow_exact exempts matching elements and counts each survivor.
    mixed = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys",
                spec,
                allow_prefixes=["public-"],
                allow_exact=["also-ok"],
            )
        ]
    )
    mixed_text = "x-api-key: public-abc, also-ok, secret-1, secret-2 request_id=abc"
    assert mixed.scrub(mixed_text) == (
        "x-api-key: public-abc, also-ok, ***, *** request_id=abc"
    )
    assert mixed.scrub_report(mixed_text)["counts"] == {"keys": 2}
    tight = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys",
                spec,
                allow_prefixes=["public-"],
                allow_exact=["also-ok"],
            )
        ],
        max_spans=1,
    )
    with pytest.raises(ValueError, match="max_spans"):
        tight.scrub(mixed_text)


def test_log_all_still_masks_a_nested_secret_token_inside_an_exact_exempt_api_key_list() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys",
                "log:all",
                allow_exact=["public-abc, AKIAIOSFODNN7EXAMPLE"],
            )
        ]
    )
    text = "x-api-key: public-abc, AKIAIOSFODNN7EXAMPLE request_id=abc"
    assert redactor.scrub(text) == "x-api-key: public-abc, *** request_id=abc"
    assert redactor.find_spans(text) == [
        {"start": 23, "end": 43, "rule": "keys", "label": "keys"}
    ]


@pytest.mark.parametrize("spec", ["log:api_key_headers", "log:all"])
@pytest.mark.parametrize(
    "text",
    [
        'x-api-key: "public-a, private-secret"',
        r'x-api-key: \"public-a, private-secret\"',
        "curl -H 'x-api-key: public-a, private-secret'",
    ],
    ids=["quoted", "escaped-quoted", "wrapper-quoted"],
)
def test_an_api_key_allowlist_preserves_a_comma_inside_a_quoted_value(
    spec: str, text: str
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("keys", spec, allow_prefixes=["public-"])]
    )

    assert redactor.scrub(text) == text
    assert redactor.contains(text) is False
    assert redactor.find_spans(text) == []


def test_quoted_and_mixed_strict_header_lists_mask_atomically() -> None:
    cases = (
        (
            "log:api_key_headers",
            'x-api-key: "KEY_ONE", "KEY_TWO"',
            "x-api-key: ***",
        ),
        (
            "log:api_key_headers",
            'x-api-key: k1, "k2", k3',
            "x-api-key: ***",
        ),
        (
            "log:api_key_headers",
            'x-api-key: k1, " status=SECRET',
            "x-api-key: ***",
        ),
        (
            "log:api_key_headers",
            "curl -H 'x-api-key: \"k1\"x" + "\\" * 2 + "'SECRET",
            "curl -H 'x-api-key: ***",
        ),
        (
            "log:api_key_headers",
            'x-api-key: "***", "KEY_TWO"',
            'x-api-key: "***", ***',
        ),
        (
            "log:api_key_headers",
            "curl -H 'x-api-key: \"KEY_ONE\", \"KEY_TWO\"' https://x",
            "curl -H 'x-api-key: ***' https://x",
        ),
        (
            "log:auth_headers_strict",
            'Authorization: "KEY_ONE", "KEY_TWO"',
            "Authorization: ***",
        ),
        (
            "log:auth_headers_strict",
            'Authorization: CustomScheme k1, "k2"',
            "Authorization: ***",
        ),
        (
            "log:auth_headers_strict",
            'Authorization: CustomScheme k1, " status=SECRET',
            "Authorization: ***",
        ),
        (
            "log:auth_headers_strict",
            'Authorization: CustomScheme k1, "next": "safe"}',
            'Authorization: ***, "next": "safe"}',
        ),
    )
    for spec, text, expected in cases:
        redactor = tors.CompiledRedactor([tors.Rule.builtin("cred", spec)])
        assert redactor.scrub(text) == expected, (spec, text)
        assert redactor.scrub(expected) == expected, (spec, expected)
        assert redactor.find_spans(expected) == []


def test_mixed_list_allowlists_split_only_bare_led_values() -> None:
    keys = tors.CompiledRedactor(
        [tors.Rule.builtin("keys", "log:api_key_headers", allow_prefixes=["public-"])]
    )
    assert keys.scrub('x-api-key: "public-a", "secret-b"') == "x-api-key: ***"
    assert keys.scrub('x-api-key: "public-a"') == 'x-api-key: "public-a"'
    assert keys.scrub('x-api-key: "public-a", "secret,b"') == "x-api-key: ***"
    assert (
        keys.scrub('x-api-key: public-a, "secret-b"')
        == 'x-api-key: public-a, ***'
    )
    assert (
        keys.scrub('x-api-key: public-a, "secret,b", tail')
        == 'x-api-key: public-a, ***, ***'
    )


def test_quoted_list_output_has_no_second_pass_spans() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("cred", "log:all")])
    text = 'x-api-key: "KEY_ONE", access_token=tok'
    expected = 'x-api-key: "***", access_token=***'

    assert redactor.scrub(text) == expected
    assert redactor.scrub(expected) == expected
    assert redactor.find_spans(expected) == []


@pytest.mark.parametrize("spec", ["log:auth_headers_strict", "log:all"])
@pytest.mark.parametrize(
    ("text", "allow_prefixes", "expected", "start", "end"),
    [
        (
            "Authorization: CustomScheme public-a, secret-b",
            ["CustomScheme public-"],
            "Authorization: CustomScheme public-a, ***",
            38,
            46,
        ),
        (
            "Authorization: CustomScheme public-a, token=secret",
            ["CustomScheme public-"],
            "Authorization: CustomScheme public-a, ***",
            38,
            50,
        ),
        (
            "Authorization: public-a, secret-b",
            ["public-"],
            "Authorization: public-a, ***",
            25,
            33,
        ),
    ],
    ids=["unknown-scheme-element", "unknown-scheme-param-element", "scheme-less"],
)
def test_a_strict_auth_prefix_allowlist_does_not_exempt_later_list_elements(
    spec: str,
    text: str,
    allow_prefixes: list[str],
    expected: str,
    start: int,
    end: int,
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", spec, allow_prefixes=allow_prefixes)]
    )
    reported = [{"start": start, "end": end, "rule": "auth", "label": "auth"}]

    assert redactor.scrub(text) == expected
    assert redactor.contains(text) is True
    assert redactor.find_spans(text) == reported
    assert redactor.scrub_report(text) == {
        "text": expected,
        "counts": {"auth": 1},
        "spans": reported,
    }
    # The exemption survives the second round, so the lane is a fixed point.
    assert redactor.scrub(expected) == expected
    assert redactor.contains(expected) is False
    assert redactor.find_spans(expected) == []


@pytest.mark.parametrize(
    ("spec", "text", "prefix", "expected", "spans"),
    [
        (
            "log:auth_headers_strict",
            'Authorization: CustomScheme pub-a"x,SECRETM7RK"z, tail',
            "CustomScheme pub",
            'Authorization: CustomScheme pub-a"x,***, ***',
            [(36, 48), (50, 54)],
        ),
        (
            "log:all",
            'Authorization: CustomScheme pub-a"x,SECRETM7RK"z, tail',
            "CustomScheme pub",
            'Authorization: CustomScheme pub-a"x,***, ***',
            [(36, 48), (50, 54)],
        ),
        (
            "log:auth_headers_strict",
            r'Authorization: CustomScheme pub-a\"x,SECRETM7RK\"z, tail',
            "CustomScheme pub",
            r'Authorization: CustomScheme pub-a\"x,***, ***',
            [(37, 50), (52, 56)],
        ),
        (
            "log:all",
            r'Authorization: CustomScheme pub-a\"x,SECRETM7RK\"z, tail',
            "CustomScheme pub",
            r'Authorization: CustomScheme pub-a\"x,***, ***',
            [(37, 50), (52, 56)],
        ),
        (
            "log:api_key_headers",
            r'x-api-key: pub-a\"x,SECRETM7RK\"z, tail',
            "pub",
            r'x-api-key: pub-a\"x,***, ***',
            [(20, 33), (35, 39)],
        ),
        (
            "log:all",
            r'x-api-key: pub-a\"x,SECRETM7RK\"z, tail',
            "pub",
            r'x-api-key: pub-a\"x,***, ***',
            [(20, 33), (35, 39)],
        ),
    ],
    ids=[
        "strict-glued-literal-quote",
        "all-glued-literal-quote",
        "strict-glued-escaped-quote",
        "all-glued-escaped-quote",
        "api-key-escaped-quote",
        "all-api-key-escaped-quote",
    ],
)
def test_a_prefix_exempt_list_splits_every_separator_the_walk_crossed(
    spec: str,
    text: str,
    prefix: str,
    expected: str,
    spans: list[tuple[int, int]],
) -> None:
    plain = tors.CompiledRedactor([tors.Rule.builtin("auth", spec)])
    assert "SECRETM7RK" not in plain.scrub(text)

    exempting = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", spec, allow_prefixes=[prefix])]
    )
    reported = [
        {"start": start, "end": end, "rule": "auth", "label": "auth"}
        for start, end in spans
    ]

    assert exempting.scrub(text) == expected
    assert "SECRETM7RK" not in exempting.scrub(text)
    assert exempting.find_spans(text) == reported
    assert exempting.scrub_report(text) == {
        "text": expected,
        "counts": {"auth": len(spans)},
        "spans": reported,
    }
    assert exempting.scrub(expected) == expected
    assert exempting.contains(expected) is False
    assert exempting.find_spans(expected) == []


@functools.cache
def _compiled_allowlist_pair(
    spec: str, prefix: str
) -> tuple[tors.CompiledRedactor, tors.CompiledRedactor]:
    return (
        tors.CompiledRedactor([tors.Rule.builtin("auth", spec)]),
        tors.CompiledRedactor([tors.Rule.builtin("auth", spec, allow_prefixes=[prefix])]),
    )


_PREFIX_LIST_SHAPES = st.sampled_from(
    [
        (
            "log:auth_headers_strict",
            "Authorization: ",
            "CustomScheme public-",
            "CustomScheme public-a",
        ),
        (
            "log:all",
            "Authorization: ",
            "CustomScheme public-",
            "CustomScheme public-a",
        ),
        ("log:auth_headers_strict", "Authorization: ", "public-", "public-a"),
        ("log:all", "Authorization: ", "public-", "public-a"),
        ("log:api_key_headers", "x-api-key: ", "public-", "public-a"),
        ("log:all", "x-api-key: ", "public-", "public-a"),
        (
            "log:auth_headers_strict",
            "authorization=",
            "CustomScheme public-",
            "CustomScheme public-a",
        ),
        ("log:api_key_headers", "x_api_key=", "public-", "public-a"),
    ]
)


@given(
    shape=_PREFIX_LIST_SHAPES,
    lead_glue=st.sampled_from(
        ("", "x", '"x', r'\"x', "'x", ")x", "]x", "&x", ";x", "==", "==x", r"\,x")
    ),
    sep=st.sampled_from((",", ", ", ",\t", ",, ", ", , ")),
    mid_glue=st.sampled_from(
        (
            "",
            "token=",
            'token="a,b",',
            'token="a,b", ',
            "k2=v2, ",
            "abc==, ",
            '"',
            r'\"',
            ")",
            "]",
            "&",
            ";",
        )
    ),
    secret=st.text(
        alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        min_size=2,
        max_size=8,
    ).map("SECRETM7RK".__add__),
    tail=st.sampled_from(
        (
            "",
            " request_id=abc",
            '"',
            r'\"',
            ")",
            "]",
            "&next=1",
            "; next=1",
            ', "OTHER"',
            " abc==",
        )
    ),
)
@settings(max_examples=200, deadline=None)
def test_a_prefix_exempt_list_never_exposes_a_secret_the_plain_lane_masks(
    shape: tuple[str, str, str, str],
    lead_glue: str,
    sep: str,
    mid_glue: str,
    secret: str,
    tail: str,
) -> None:
    spec, header, prefix, lead = shape
    text = f"{header}{lead}{lead_glue}{sep}{mid_glue}{secret}{tail}"
    plain, exempting = _compiled_allowlist_pair(spec, prefix)

    plain_out = plain.scrub(text)
    out = exempting.scrub(text)
    spans = exempting.find_spans(text)
    report = exempting.scrub_report(text)

    assert report["text"] == out
    assert report["spans"] == spans
    assert report["counts"] == ({"auth": len(spans)} if spans else {})
    assert exempting.contains(text) is bool(spans)
    assert exempting.scrub(out) == out
    assert exempting.find_spans(out) == []
    assert exempting.contains(out) is False
    if secret not in plain_out:
        assert secret not in out, (spec, text, out)


@pytest.mark.parametrize("spec", ["log:auth_headers_strict", "log:all"])
@pytest.mark.parametrize(
    ("text", "expected", "end_marker"),
    [
        (
            "Authorization: CustomScheme k1, k2=v2 request_id=abc",
            "Authorization: *** request_id=abc",
            " request_id=abc",
        ),
        (
            "Authorization: CustomScheme k2=v2, k3=v3 request_id=abc",
            "Authorization: *** request_id=abc",
            " request_id=abc",
        ),
        (
            "Authorization: CustomScheme k1, k2=v2, secret request_id=abc",
            "Authorization: ***",
            None,
        ),
        (
            "Authorization: CustomScheme k2=v2, secret request_id=abc",
            "Authorization: ***",
            None,
        ),
        (
            "Authorization: CustomScheme k1, k2=v2, abc== request_id=abc",
            "Authorization: ***",
            None,
        ),
        (
            "Authorization: CustomScheme k2=v2, abc== request_id=abc",
            "Authorization: ***",
            None,
        ),
        (
            "Authorization: CustomScheme k2=v2, abc= request_id=abc",
            "Authorization: ***",
            None,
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
def test_a_strict_auth_param_list_preserves_trailing_logfmt(
    spec: str, text: str, expected: str, end_marker: str | None
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", spec)])
    end = text.index(end_marker) if end_marker is not None else len(text)
    spans = [
        {
            "start": len("Authorization: "),
            "end": end,
            "rule": "auth",
            "label": "auth",
        }
    ]

    assert redactor.scrub(text) == expected
    assert redactor.find_spans(text) == spans
    assert redactor.scrub_report(text) == {
        "text": expected,
        "counts": {"auth": 1},
        "spans": spans,
    }
    assert redactor.scrub(expected) == expected
    assert redactor.find_spans(expected) == []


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
            "Authorization: ***",
        ),
    ],
    ids=[
        "quoted-secret-after-param",
        "signature-quoted-secret-after-param",
        "closer-secret-after-param",
        "query-quoted-secret-after-param",
        "escaped-quote-secret-after-param",
        "escaped-backslash-quote-secret-after-param",
        "colon-amp-secret-after-param",
        "compact-closer-secret-after-param",
        "compact-quote-secret-after-param",
        "compact-semicolon-secret-after-param",
        "nbsp-secret-after-param",
        "empty-comma-quoted-secret-after-param",
        "bare-then-quoted-secret-after-param",
        "bracket-list-secret-after-param",
        "semicolon-secret-after-param",
        "query-amp-fail-closed",
        "cookie-anchor-fail-closed",
        "pipe-cookie-anchor-fail-closed",
        "pem-anchor-fail-closed",
    ],
)
def test_a_strict_auth_param_list_fails_closed_on_malformed_comma_tails(
    text: str, expected_strict: str, expected_all: str
) -> None:
    for spec, expected in (
        ("log:auth_headers_strict", expected_strict),
        ("log:all", expected_all),
    ):
        redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", spec)])
        report = redactor.scrub_report(text)
        assert report["text"] == expected
        assert redactor.scrub(text) == expected
        assert report["spans"] == redactor.find_spans(text)
        assert report["counts"] == {"auth": len(report["spans"])}
        assert redactor.scrub(expected) == expected
        assert redactor.find_spans(expected) == []


@pytest.mark.parametrize("spec", ["log:auth_headers_strict", "log:all"])
def test_a_strict_auth_allowlist_leaves_a_quoted_value_and_param_list_whole(
    spec: str,
) -> None:
    # A comma inside a quoted value is value content, so the whole value masks
    # and a prefix exemption never splits it.
    quoted = 'Authorization: CustomScheme "public-a, secret-b"'
    prefix = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", spec, allow_prefixes=["CustomScheme public-"])]
    )
    assert prefix.scrub(quoted) == "Authorization: ***"
    assert prefix.find_spans(quoted) == [
        {"start": 15, "end": 48, "rule": "auth", "label": "auth"}
    ]

    # A `#auth-param` list is one structured credential, so a prefix exemption
    # that matches it covers the whole value and never takes it apart. Under
    # `log:all`, an exempt strict candidate falls back to the non-strict
    # credential-only span, whose subject excludes the scheme word.
    params = "Authorization: CustomScheme public-a=1, secret-b=2"
    if spec == "log:all":
        assert prefix.scrub(params) == "Authorization: CustomScheme ***"
        assert prefix.contains(params) is True
        assert prefix.find_spans(params) == [
            {"start": 28, "end": 50, "rule": "auth", "label": "auth"}
        ]
    else:
        assert prefix.scrub(params) == params
        assert prefix.contains(params) is False
        assert prefix.find_spans(params) == []

    # A whole-credential exemption is atomic in both spellings, even when a
    # prefix entry also matches.
    for allow_prefixes in ([], ["CustomScheme public-"]):
        exact = tors.CompiledRedactor(
            [
                tors.Rule.builtin(
                    "auth",
                    spec,
                    allow_exact=["CustomScheme public-a, secret-b"],
                    allow_prefixes=allow_prefixes,
                )
            ]
        )
        text = "Authorization: CustomScheme public-a, secret-b"
        if spec == "log:all":
            assert exact.scrub(text) == "Authorization: CustomScheme ***"
            assert exact.contains(text) is True
            assert exact.find_spans(text) == [
                {"start": 28, "end": 46, "rule": "auth", "label": "auth"}
            ]
        else:
            assert exact.scrub(text) == text
            assert exact.contains(text) is False
            assert exact.find_spans(text) == []


@pytest.mark.parametrize("spec", ["log:auth_headers_strict", "log:all"])
def test_a_strict_auth_query_allowlist_splits_list_elements(spec: str) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", spec, allow_prefixes=["safe_"])]
    )
    for text, expected in (
        ("?Authorization=safe_1, SECRETVALUE", "?Authorization=safe_1, ***"),
        (
            "X-Api-Key=k1&Authorization=safe_1, SECRETVALUE",
            (
                "X-Api-Key=***&Authorization=safe_1, ***"
                if spec == "log:all"
                else "X-Api-Key=k1&Authorization=safe_1, ***"
            ),
        ),
    ):
        assert redactor.scrub(text) == expected
        assert redactor.scrub(expected) == expected


@pytest.mark.parametrize("spec", ["log:auth_headers_strict", "log:all"])
def test_a_strict_auth_allowlist_judges_and_counts_each_list_element(spec: str) -> None:
    rule = tors.Rule.builtin(
        "auth",
        spec,
        allow_prefixes=["CustomScheme public-"],
        allow_exact=["also-ok"],
    )
    redactor = tors.CompiledRedactor([rule])
    text = (
        "Authorization: CustomScheme public-a, also-ok, secret-1, secret-2 request_id=abc"
    )
    expected = "Authorization: CustomScheme public-a, also-ok, ***, *** request_id=abc"
    reported = [
        {"start": 47, "end": 55, "rule": "auth", "label": "auth"},
        {"start": 57, "end": 65, "rule": "auth", "label": "auth"},
    ]

    assert redactor.scrub(text) == expected
    assert redactor.find_spans(text) == reported
    assert redactor.scrub_report(text) == {
        "text": expected,
        "counts": {"auth": 2},
        "spans": reported,
    }
    assert redactor.scrub(expected) == expected

    with pytest.raises(ValueError, match="max_spans"):
        tors.CompiledRedactor([rule], max_spans=1).scrub(text)


_PRESERVED_PREFIX_SEMICOLON_LED_CASES = [
    (
        "log:api_key_headers",
        "x-api-key: *** ;public-a, secret-b",
        ";public-",
    ),
    (
        "log:auth_headers_strict",
        "Authorization: *** ;public-a, secret-b",
        ";public-",
    ),
    (
        "log:api_key_headers",
        "x-api-key: ***;public-a, secret-b",
        "public-",
    ),
]
_PRESERVED_PREFIX_SEMICOLON_LED_IDS = [
    "preserved-prefix-semicolon-led-api-key",
    "preserved-prefix-semicolon-led-auth-value",
    "preserved-prefix-glued-semicolon-led-api-key",
]


@pytest.mark.parametrize(
    ("spec", "text", "allow_prefix"),
    [
        (
            "log:auth_headers_strict",
            'Authorization: CustomScheme "public-a, secret-b"',
            'CustomScheme "public-',
        ),
        (
            "log:auth_headers_strict",
            'Authorization: CustomScheme "public-a", secret-b',
            'CustomScheme "public-',
        ),
        (
            "log:auth_headers_strict",
            "Authorization: CustomScheme )public-a, secret-b",
            "CustomScheme )public-",
        ),
        (
            "log:api_key_headers",
            "x-api-key: )public-a, secret-b",
            ")public-",
        ),
        (
            "log:api_key_headers",
            "x-api-key: ;public-a, secret-b",
            ";public-",
        ),
        (
            "log:auth_headers_strict",
            "Authorization: ;public-a, secret-b",
            ";public-",
        ),
        (
            "log:auth_headers_strict",
            "Authorization: CustomScheme ;public-a, secret-b",
            "CustomScheme ;public-",
        ),
        *_PRESERVED_PREFIX_SEMICOLON_LED_CASES,
    ],
    ids=[
        "quoted-value",
        "quote-led-value",
        "closer-led-auth-value",
        "closer-led-api-key",
        "semicolon-led-api-key",
        "semicolon-led-auth-value",
        "semicolon-led-scheme-value",
        *_PRESERVED_PREFIX_SEMICOLON_LED_IDS,
    ],
)
def test_frame_led_credentials_stay_atomic_under_a_matching_prefix_allowlist(
    spec: str, text: str, allow_prefix: str
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("credential", spec, allow_prefixes=[allow_prefix])]
    )

    assert redactor.scrub(text) == text
    assert redactor.contains(text) is False
    assert redactor.find_spans(text) == []


@pytest.mark.parametrize(
    ("spec", "text", "allow_prefix", "expected"),
    [
        (
            "log:api_key_headers",
            "x-api-key: public-a, secret-b",
            "public-",
            "x-api-key: public-a, ***",
        ),
        (
            "log:auth_headers_strict",
            "Authorization: public-a, secret-b",
            "public-",
            "Authorization: public-a, ***",
        ),
    ],
    ids=["api-key", "auth-value"],
)
def test_non_frame_led_lists_still_split_under_a_matching_prefix_allowlist(
    spec: str, text: str, allow_prefix: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("credential", spec, allow_prefixes=[allow_prefix])]
    )

    assert redactor.scrub(text) == expected
    assert redactor.scrub(expected) == expected
    secret_start = text.index("secret-b")
    assert [
        (span["start"], span["end"]) for span in redactor.find_spans(text)
    ] == [(secret_start, secret_start + len("secret-b"))]


@pytest.mark.parametrize(
    ("text", "allow_prefix", "expected"),
    [
        (
            "Authorization: CustomScheme public-a,token=secret",
            "CustomScheme public-",
            "Authorization: CustomScheme public-a,***",
        ),
        (
            'Authorization: CustomScheme public-a,token="secret,with,commas",other=secret',
            "CustomScheme public-",
            "Authorization: CustomScheme public-a,***,***",
        ),
        (
            r'Authorization: CustomScheme public-\"a,b\", secret',
            "CustomScheme public-",
            r'Authorization: CustomScheme public-\"a,***, ***',
        ),
        (
            'Authorization: CustomScheme public-"a,b, secret',
            "CustomScheme public-",
            'Authorization: CustomScheme public-"a,***, ***',
        ),
        (
            r'Authorization: CustomScheme \"public-a", secret-b',
            r'CustomScheme \"public-',
            r'Authorization: CustomScheme \"public-a", secret-b',
        ),
        (
            'Authorization: "public-a",secret-b',
            "public-",
            "Authorization: ***",
        ),
        (
            "Authorization: )public-a,secret-b",
            ")public-",
            "Authorization: )public-a,secret-b",
        ),
        (
            r"Authorization: CustomScheme public-a\,private, secret",
            "CustomScheme public-",
            r"Authorization: CustomScheme public-a\,private, ***",
        ),
        (
            'Authorization: CustomScheme public-"a, secret-b"',
            "CustomScheme public-",
            'Authorization: CustomScheme public-"a, ***"',
        ),
        (
            'Authorization: CustomScheme public-"a, secret-b status=200 "',
            "CustomScheme public-",
            'Authorization: CustomScheme public-"a, *** status=200 "',
        ),
        (
            r'Authorization: CustomScheme public-\"a, secret-b status=200 "',
            "CustomScheme public-",
            r'Authorization: CustomScheme public-\"a, *** status=200 "',
        ),
        (
            'Authorization: public-a"x,token="a,b", SECRETM7RK00',
            "public-",
            'Authorization: public-a"x,***, ***',
        ),
    ],
    ids=[
        "compact-param",
        "quoted-param-commas",
        "escaped-quoted-region",
        "unclosed-quote",
        "escaped-quote-led-atomic",
        "scheme-less-quote-led-atomic",
        "scheme-less-closer-led-atomic",
        "escaped-comma",
        "quote-closes-at-the-list-span",
        "quote-closes-after-the-list-span",
        "escaped-quote-desynchronizes-after-the-list-span",
        "scheme-less-mid-value-quote-preserves-fixed-point",
    ],
)
def test_strict_auth_allowlist_preserves_list_boundaries(
    text: str, allow_prefix: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", "log:auth_headers_strict", allow_prefixes=[allow_prefix])]
    )

    assert redactor.scrub(text) == expected
    assert redactor.scrub(expected) == expected


def test_log_all_still_masks_a_nested_secret_token_inside_an_exact_exempt_strict_list() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "auth",
                "log:all",
                allow_exact=["CustomScheme public-a, AKIAIOSFODNN7EXAMPLE"],
            )
        ]
    )
    text = "Authorization: CustomScheme public-a, AKIAIOSFODNN7EXAMPLE request_id=abc"
    assert redactor.scrub(text) == "Authorization: CustomScheme *** request_id=abc"
    assert redactor.find_spans(text) == [
        {"start": 28, "end": 58, "rule": "auth", "label": "auth"}
    ]


def test_the_strict_and_api_key_lanes_expose_independent_allowlists() -> None:
    # Each new lane is its own `log:` builtin over its own scanner, so a caller
    # can exempt one header value without exempting a neighbouring one.
    strict = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", "log:auth_headers_strict", allow_exact=["public_tok"])]
    )
    text = "Authorization: public_tok\nAuthorization: private_tok"
    assert strict.scrub(text) == "Authorization: public_tok\nAuthorization: ***"

    keys = tors.CompiledRedactor(
        [tors.Rule.builtin("key", "log:api_key_headers", allow_prefixes=["public-"])]
    )
    keyed = "x-api-key: public-abc123\nx-api-key: secret-abc123"
    assert keys.scrub(keyed) == "x-api-key: public-abc123\nx-api-key: ***"

    bearer = tors.CompiledRedactor(
        [tors.Rule.builtin("bearer", "log:bare_bearer_strict", allow_exact=["1234567890"])]
    )
    assert (
        bearer.scrub("Bearer 1234567890 Bearer 0987654321")
        == "Bearer 1234567890 Bearer ***"
    )

    # An allowlist on one lane never exempts another lane's span.
    both = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "auth", "log:auth_headers_strict", allow_exact=["public_tok"]
            ),
            tors.Rule.builtin("key", "log:api_key_headers"),
        ]
    )
    assert both.scrub("x-api-key: public_tok") == "x-api-key: ***"


def test_builtin_preset_allowlists_and_refusals() -> None:
    exempting = tors.CompiledRedactor(
        [tors.Rule.builtin("bearer", "log:all", allow_prefixes=["public-"])]
    )
    assert (
        exempting.scrub(
            "Bearer public-token-1234567890 Bearer secret-token-1234567890"
        )
        == "Bearer public-token-1234567890 Bearer ***"
    )
    folded = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "bearer",
                "log:all",
                allow_exact=["TRUSTED-token-1234567890"],
                allow_case_insensitive=True,
            )
        ]
    )
    assert (
        folded.scrub("Bearer trusted-token-1234567890")
        == "Bearer trusted-token-1234567890"
    )
    # Every invented alias is refused, and the message names the accepted set.
    for alias in (
        "log:none",
        "secret:none",
        "pii:none",
        "default",
        "all",
        "log:structured",
        "secret:structured",
    ):
        with pytest.raises(ValueError) as exc_info:
            tors.CompiledRedactor([tors.Rule.builtin("x", alias)])
        message = str(exc_info.value)
        for preset in (
            "log:default",
            "log:all",
            "secret:default",
            "secret:all",
            "pii:default",
            "pii:structured",
            "pii:all",
        ):
            assert preset in message, (alias, preset, message)
    # A builtin still refuses a validator and a capture-only replacement.
    with pytest.raises(ValueError, match="validator"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "builtin",
                    "name": "x",
                    "builtin": "log:all",
                    "validator": "has_digit",
                }
            ]
        )
    with pytest.raises(ValueError, match="mask_capture"):
        tors.CompiledRedactor(
            [tors.Rule.builtin("x", "log:all", replace=tors.Replace.mask_capture())]
        )


def test_an_exempt_longer_card_does_not_hide_a_shorter_valid_card() -> None:
    text = "4111 1111 1111 1111 003"
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("family", "pii:structured", allow_exact=[text])]
    )

    assert redactor.scrub(text) == "*** 003"
    assert redactor.find_spans(text) == [
        {"start": 0, "end": 19, "rule": "family", "label": "family"}
    ]
    assert redactor.contains(text) is True


def test_log_preset_scans_once_where_the_chain_iterates() -> None:
    # The preset scans the original text once, so the userinfo mask and the
    # escaped-newline DETAIL deletion are two adjacent spans and each gets its
    # own replacement; `scrub_log_text` masks the userinfo first and its next
    # round deletes the remainder. `docs/api.md` documents the divergence.
    redactor = tors.CompiledRedactor([tors.Rule.builtin("family", "log:all")])
    divergent = "https://u:p@h\\nDETAIL:secret"
    assert redactor.scrub(divergent) == "https://******"
    assert tors.scrub_log_text(divergent, rules="all") == "https://***"


def test_builtin_auth_headers_applies_the_guarded_bare_scheme_contract() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "builtin", "name": "auth", "builtin": "log:auth_headers"}]
    )

    assert redactor.scrub("Token ghp_0123456789abcdef") == "Token ***"
    assert redactor.scrub("Basic dXNlcjpwYXNzMTIzNDU2") == "Basic ***"
    assert redactor.scrub("Authorization: Bearer short") == "Authorization: Bearer ***"
    for text in ["bearer of bad news", "Token abcdefghijklmnop", "Basic dXNlcjpwYXNz"]:
        assert redactor.scrub(text) is text, text


def test_builtin_uri_userinfo_full_masks_the_whole_userinfo_with_redactor_spans() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("userinfo_full", "log:uri_userinfo_full")]
    )

    # The opt-in widest mode subsumes the password rule: a passwordless
    # authority masks too, and the spans are the whole userinfo segment.
    text = "https://token@h postgres://u:pw@db/x"
    assert redactor.scrub(text) == "https://***@h postgres://***@db/x"
    assert redactor.scrub(text) == tors.scrub_log_text(text, ["uri_userinfo_full"])
    report = redactor.scrub_report(text)
    assert report["text"] == "https://***@h postgres://***@db/x"
    assert [(span["start"], span["end"]) for span in report["spans"]] == [(8, 13), (27, 31)]
    # Empty and colon-only userinfo, and a host-only authority, stay as they are.
    for untouched in [
        "https://@host",
        "https://:@host",
        "https://::\\nDETAIL:x",
        "https://example.com:8080/api",
    ]:
        assert redactor.scrub(untouched) is untouched, untouched
        assert redactor.find_spans(untouched) == [], untouched
    # The password-only rule keeps its own narrower span on the same text.
    narrow = tors.CompiledRedactor([tors.Rule.builtin("userinfo", "log:uri_userinfo")])
    assert narrow.scrub(text) == "https://token@h postgres://u:***@db/x"


def test_builtin_bare_bearer_masks_token_shaped_values_with_redactor_spans() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("bearer", "log:bare_bearer")])

    text = "Bearer status-secret and Bearer ab1234"
    masked = "Bearer *** and Bearer ***"
    assert redactor.scrub(text) == masked
    assert redactor.scrub(text) == tors.scrub_log_text(text, ["bare_bearer"])
    report = redactor.scrub_report(text)
    assert report["text"] == masked
    assert [(span["start"], span["end"]) for span in report["spans"]] == [
        (7, 20),
        (32, 38),
    ]
    # The prose the conservative `auth_headers` guard protects stays as it is,
    # and so does an already-masked value.
    for untouched in [
        "bearer status-secret",
        "Bearer secretword",
        "Bearer Authorization: Bearer short",
        "Bearer ***",
        # An assignment anchor or header frame owns its value: the bare lane
        # never reports a span that would overwrite the key.
        'Bearer access_token="my-real-oauth-secret-value"',
        'WWW-Authenticate: Bearer realm="admin", error="invalid_token"',
        'Bearer realm=" admin"',
        'Bearer password= mysecret',
    ]:
        assert redactor.scrub(untouched) is untouched, untouched
        assert redactor.find_spans(untouched) == [], untouched
    # A singly escaped padded token masks on the single-pass surface exactly as
    # it does through the chain.
    escaped = r'\"Bearer dG9rZW4=\"'
    assert redactor.scrub(escaped) == r'\"Bearer ***\"'
    assert redactor.scrub(escaped) == tors.scrub_log_text(escaped, ["bare_bearer"])
    # Both grammars scan independently and union overlapping spans, so the
    # composed builtins match `scrub_log_text(..., ["auth_headers", "bare_bearer"])`
    # across mixed and doubled-scheme inputs.
    combined = tors.CompiledRedactor(
        [
            tors.Rule.builtin("auth", "log:auth_headers"),
            tors.Rule.builtin("bearer", "log:bare_bearer"),
        ]
    )
    mixed = "Authorization: Bearer short Bearer ab1234"
    assert combined.scrub(mixed) == "Authorization: Bearer *** Bearer ***"
    assert combined.scrub(mixed) == tors.scrub_log_text(
        mixed, ["auth_headers", "bare_bearer"]
    )
    for doubled, expected in (
        ("Authorization: Bearer Bearer ab1234", "Authorization: Bearer *** ***"),
        (
            "Authorization: Token Bearer status-secret",
            "Authorization: Token *** ***",
        ),
        ("Authorization: Bearer (Bearer ab1234)", "Authorization: Bearer ***)"),
    ):
        assert combined.scrub(doubled) == expected, doubled
        assert (
            tors.scrub_log_text(doubled, ["auth_headers", "bare_bearer"]) == expected
        ), doubled
    # `log:auth_headers` keeps its own pinned verdict on the same text.
    narrow = tors.CompiledRedactor([tors.Rule.builtin("auth", "log:auth_headers")])
    assert narrow.scrub(mixed) == "Authorization: Bearer *** Bearer ab1234"


@pytest.mark.parametrize(
    ("text", "expected", "start", "end"),
    [
        # The reported shapes: a token followed by punctuation, a phrase-ending
        # colon, or the query separator is one span that ends before it.
        (
            "upstream said Bearer abc123secret: token expired",
            "upstream said Bearer ***: token expired",
            21,
            33,
        ),
        ("retry with Bearer abc123secret!", "retry with Bearer ***!", 18, 30),
        ("Bearer abc123secret#", "Bearer ***#", 7, 19),
        (
            "callback url=https://api.test/cb?auth=Bearer abc123secret&",
            "callback url=https://api.test/cb?auth=Bearer ***&",
            45,
            57,
        ),
    ],
)
def test_builtin_bare_bearer_masks_punctuation_terminated_credentials(
    text: str, expected: str, start: int, end: int
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("bearer", "log:bare_bearer")])
    assert redactor.scrub(text) == expected
    assert redactor.scrub(text) == tors.scrub_log_text(text, ["bare_bearer"])
    assert redactor.find_spans(text) == [
        {"start": start, "end": end, "rule": "bearer", "label": "bearer"}
    ]
    # A single compiled pass is already the fixed point.
    assert redactor.scrub(expected) == expected
    # The default-replacement `log:all` builtin leaves no secret behind either.
    all_default = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    assert "abc123secret" not in all_default.scrub(text)


@pytest.mark.parametrize(
    ("text", "expected", "spans"),
    [
        # The reported shapes under the published preset: every mask carries the
        # caller's replacement, and no part of the secret survives.
        (
            "upstream said Bearer abc123secret: token expired",
            "upstream said Bearer [REDACTED]: token expired",
            [(21, 33)],
        ),
        (
            "retry with Bearer abc123secret!",
            "retry with Bearer [REDACTED]!",
            [(18, 30)],
        ),
        ("Bearer abc123secret#", "Bearer [REDACTED]#", [(7, 19)]),
        # The query shape masks whole: the bare lane takes the token and the
        # query lane the `?auth=` value.
        (
            "callback url=https://api.test/cb?auth=Bearer abc123secret&",
            "callback url=https://api.test/cb?auth=[REDACTED] [REDACTED]&",
            [(38, 44), (45, 57)],
        ),
        # Span coordinates are character indices, so a non-ASCII prefix shifts
        # them by characters rather than bytes.
        (
            "héllo Bearer abc123secret! tail",
            "héllo Bearer [REDACTED]! tail",
            [(13, 25)],
        ),
        (
            "日本語 Bearer abc123secret: token",
            "日本語 Bearer [REDACTED]: token",
            [(11, 23)],
        ),
        (
            "🔐 Bearer abc123secret! tail",
            "🔐 Bearer [REDACTED]! tail",
            [(9, 21)],
        ),
    ],
)
def test_builtin_all_preset_masks_punctuation_terminated_credentials(
    text: str, expected: str, spans: list[tuple[int, int]]
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("all", "log:all", replace=tors.Replace.literal("[REDACTED]"))]
    )
    got = redactor.scrub(text)
    assert got == expected
    assert [
        (reported["start"], reported["end"])
        for reported in redactor.find_spans(text)
    ] == spans
    assert "abc123secret" not in got


def test_builtin_uri_query_creds_bare_masks_index_zero_parameters() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("bare_query", "log:uri_query_creds_bare")]
    )

    text = "key=x&token=y"
    assert redactor.scrub(text) == "key=***&token=***"
    assert redactor.scrub(text) == tors.scrub_log_text(text, ["uri_query_creds_bare"])
    report = redactor.scrub_report(text)
    assert report["text"] == "key=***&token=***"
    assert [(span["start"], span["end"]) for span in report["spans"]] == [
        (4, 5),
        (12, 13),
    ]
    # Only a byte-0, `?`, or `&` anchor arms the lane, and the narrow rule
    # keeps its pinned verdict on the same text.
    for untouched in [" key=x", "x=1 key=x", "%6bey=x", "key="]:
        assert redactor.scrub(untouched) is untouched, untouched
        assert redactor.find_spans(untouched) == [], untouched
    narrow = tors.CompiledRedactor(
        [tors.Rule.builtin("query", "log:uri_query_creds_extended")]
    )
    assert narrow.scrub("key=x") == "key=x"


def test_builtin_auth_headers_extended_masks_the_structural_grammar() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("auth_ext", "log:auth_headers_extended")]
    )

    text = "Proxy-Authorization: Basic dXNlcjpwYXNz"
    assert redactor.scrub(text) == "Proxy-Authorization: Basic ***"
    assert redactor.scrub(text) == tors.scrub_log_text(text, ["auth_headers_extended"])
    report = redactor.scrub_report(text)
    assert [(span["start"], span["end"]) for span in report["spans"]] == [(27, 39)]
    # The opaque scheme-less branch, an `#auth-param` list, and a swallowed
    # trailing field each report the value span the chain splices.
    for case, expected in (
        ("Authorization: abcdefghijklmnop1234", "Authorization: ***"),
        (
            'Authorization: Digest username="Mufasa", realm="x"',
            "Authorization: Digest ***",
        ),
        (
            "Authorization: Bearer abcdef123456 status=200",
            "Authorization: Bearer *** status=200",
        ),
        ("Authorization: Bearer ***", "Authorization: Bearer ***"),
    ):
        assert redactor.scrub(case) == expected, case
        assert redactor.scrub(case) == tors.scrub_log_text(
            case, ["auth_headers_extended"]
        ), case
    # Prose, 2-word PascalCase enums, challenge headers, and hyphen-prefixed
    # header names are spared.
    for untouched in [
        "Authorization: InvalidSignature",
        "Authorization: unable to authenticate",
        'WWW-Authenticate: Bearer realm="admin"',
        "X-Authorization: Bearer abcdef123456",
    ]:
        assert redactor.scrub(untouched) is untouched, untouched
        assert redactor.find_spans(untouched) == [], untouched


def test_builtin_ambiguous_unknown_scheme_spans_are_whole_and_atomic() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", "log:auth_headers_extended")]
    )
    text = "Authorization: AbcdefGhijKlmnop token=SECRETALPHA"
    assert redactor.scrub(text) == "Authorization: ***"
    assert redactor.scrub(text) == tors.scrub_log_text(
        text, ["auth_headers_extended"]
    )
    assert redactor.find_spans(text) == [
        {"start": 15, "end": 49, "rule": "auth", "label": "auth"}
    ]
    assert redactor.scrub_report(text) == {
        "text": "Authorization: ***",
        "counts": {"auth": 1},
        "spans": [{"start": 15, "end": 49, "rule": "auth", "label": "auth"}],
    }
    marker = "Authorization: AbcdefGhijKlmnop ***"
    assert redactor.scrub(marker) == "Authorization: *** ***"
    assert redactor.find_spans(marker) == [
        {"start": 15, "end": 31, "rule": "auth", "label": "auth"}
    ]
    whole_exact = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "auth",
                "log:auth_headers_extended",
                allow_exact=["AbcdefGhijKlmnop token=SECRETALPHA"],
            )
        ]
    )
    assert whole_exact.scrub(text) == text
    assert whole_exact.find_spans(text) == []
    suffix_exact = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "auth",
                "log:auth_headers_extended",
                allow_exact=["token=SECRETALPHA"],
            )
        ]
    )
    assert suffix_exact.scrub(text) == "Authorization: ***"
    assert suffix_exact.find_spans(text) == [
        {"start": 15, "end": 49, "rule": "auth", "label": "auth"}
    ]
    default = tors.CompiledRedactor([tors.Rule.builtin("auth", "log:default")])
    folded_text = (
        "Authorization: Bearer abc\n"
        "X-Authorization: CustomSchemeSignature token=secret"
    )
    folded_want = "Authorization: Bearer ***\nX-Authorization: ***"
    assert default.scrub(folded_text) == folded_want
    assert default.scrub_folded(folded_text, mode="renderless") == folded_want
    assert default.scrub_folded(folded_want, mode="renderless") == folded_want
    nested = "Authorization: Bearer X-Authorization: CustomSchemeSignature token=secret"
    assert default.scrub(nested) == "Authorization: Bearer X-Authorization: ***"
    assert (
        default.scrub_folded(nested, mode="renderless")
        == "Authorization: Bearer X-Authorization: ***"
    )


def test_the_hawk_scheme_masks_through_every_compiled_auth_stage() -> None:
    text = "Authorization: Hawk mac=SECRETMARKER123"
    for builtin in (
        "log:auth_headers_extended",
        "log:auth_headers_strict",
        "log:all",
    ):
        redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", builtin)])
        assert redactor.scrub(text) == "Authorization: Hawk ***", builtin


def test_builtin_auth_headers_strict_resolves_one_credential_and_keeps_prose() -> None:
    """The strict builtin resolves one RFC 9110 credential, so diagnostic prose
    after it survives, the reported span covers only the credential, and an
    allowlisted value survives whole. A staged extended-then-strict redactor
    keeps the extended lane's own single-token span, which is why the staged
    output differs from the one-shot one on a nested scheme."""
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", "log:auth_headers_strict")]
    )
    text = "Authorization: Bearer super-secret-jwt db connection dropped"
    assert redactor.scrub(text) == "Authorization: Bearer *** db connection dropped"
    assert redactor.scrub(text) == tors.scrub_log_text(text, ["auth_headers_strict"])
    assert redactor.find_spans(text) == [
        {"start": 22, "end": 38, "rule": "auth", "label": "auth"}
    ]

    allowlisted = "Authorization: Bearer public_tok db prose"
    allow = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "auth", "log:auth_headers_strict", allow_exact=["public_tok"]
            )
        ]
    )
    assert allow.scrub(allowlisted) is allowlisted
    assert allow.find_spans(allowlisted) == []

    staged = tors.CompiledRedactor(
        [
            tors.Rule.builtin("wide", "log:auth_headers_extended", stage=0),
            tors.Rule.builtin("narrow", "log:auth_headers_strict", stage=1),
        ]
    )
    assert staged.scrub(text) == "Authorization: Bearer *** db connection dropped"
    for case, one_shot, staged_out in (
        (
            "Authorization: Bearer Token status=500",
            "Authorization: Bearer ***",
            "Authorization: Bearer *** status=500",
        ),
        (
            "Authorization: Bearer Token mac=secret",
            "Authorization: Bearer ***",
            "Authorization: Bearer *** mac=secret",
        ),
        (
            "Authorization: Bearer Token Bearer: abcdef",
            "Authorization: Bearer *** abcdef",
            "Authorization: Bearer *** Bearer: abcdef",
        ),
    ):
        assert redactor.scrub(case) == one_shot, case
        assert staged.scrub(case) == staged_out, case
        # The extended stage owns the inner scheme token; the strict stage has
        # nothing left to mask in that already-masked value.
        assert [
            (span["start"], span["end"], span["rule"])
            for span in staged.find_spans(case)
        ] == [(22, 27, "wide")], case


def test_builtin_http_status_diagnostic_survives_literal_bearer_credential() -> None:
    text = "Authorization: Bearer super_secret_token_987654321 :: 401"
    expected_spans = [
        {"start": 22, "end": 50, "rule": "auth", "label": "auth"}
    ]
    for builtin in (
        "log:auth_headers",
        "log:auth_headers_extended",
        "log:auth_headers_strict",
        "log:all",
    ):
        redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", builtin)])
        out = redactor.scrub(text)
        assert out == "Authorization: Bearer *** :: 401", builtin
        assert redactor.find_spans(text) == expected_spans, builtin
        assert redactor.contains(text) is True, builtin
        assert redactor.matched_labels(text) == ["auth"], builtin
        assert redactor.scrub_report(text) == {
            "text": out,
            "counts": {"auth": 1},
            "spans": expected_spans,
        }, builtin
        custom = tors.CompiledRedactor(
            [tors.Rule.builtin("auth", builtin)], default_replace="[X]"
        )
        assert custom.scrub(text) == "Authorization: Bearer [X] :: 401", builtin
        assert custom.find_spans(text) == expected_spans, builtin
        already = "Authorization: Bearer *** :: 401"
        assert redactor.scrub(already) is already, builtin
        if builtin != "log:auth_headers":
            assert redactor.find_spans(already) == [], builtin


def test_scheme_collapsed_correlation_token_stays_borrowed_without_spans() -> None:
    token = "Bearer~2cfeea2142b1"
    text = f"Authorization: {token} :: 401"
    for builtin in ("log:auth_headers_strict", "log:all"):
        redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", builtin)])
        out = redactor.scrub(text)
        assert out is text, builtin
        assert redactor.find_spans(text) == [], builtin
        assert redactor.find_spans(text, resolve_overlaps=False) == [], builtin
        assert redactor.scrub_report(text) == {
            "text": text,
            "counts": {},
            "spans": [],
        }, builtin
        assert redactor.contains(text) is False, builtin
        assert redactor.matched_labels(text) == [], builtin
        assert redactor.scrub_folded(text, mode="nfkc_default_ignorable") == text
        assert redactor.find_spans_folded(text, mode="nfkc_default_ignorable") == []
        assert redactor.contains_folded(text, mode="nfkc_default_ignorable") is False
        custom = tors.CompiledRedactor(
            [tors.Rule.builtin("auth", builtin)], default_replace="[X]"
        )
        assert custom.scrub(text) is text, builtin
        assert custom.find_spans(text) == [], builtin
        allow = tors.CompiledRedactor(
            [tors.Rule.builtin("auth", builtin, allow_exact=[token])]
        )
        assert allow.scrub(text) is text, builtin
        assert allow.find_spans(text) == [], builtin
        limited = tors.CompiledRedactor(
            [tors.Rule.builtin("auth", builtin)], max_spans=0
        )
        assert limited.scrub(text) is text, builtin
        assert limited.find_spans(text) == [], builtin


@pytest.mark.parametrize("tail", [" rejected", " :: 401"], ids=["prose", "status"])
@pytest.mark.parametrize("spec", ["log:auth_headers_strict", "log:all"])
def test_uri_query_scheme_correlation_clean_tails_emit_no_spans(
    tail: str, spec: str
) -> None:
    text = f"?authorization=Bearer~2cfeea2142b1{tail}"
    redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", spec)])

    assert redactor.scrub(text) is text
    assert redactor.find_spans(text) == []
    assert redactor.contains(text) is False
    assert redactor.scrub_report(text) == {"text": text, "counts": {}, "spans": []}


def test_scheme_collapsed_correlation_serialized_bare_frames_emit_no_spans() -> None:
    token = "Bearer~2cfeea2142b1"
    depth_one = json.dumps({"error": f"failed Authorization: {token} :: 401"})
    depth_two = json.dumps({"msg": depth_one})
    for text in (json.dumps({"msg": depth_one}), json.dumps({"msg": depth_two})):
        for builtin in ("log:auth_headers_strict", "log:all"):
            redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", builtin)])

            assert redactor.scrub(text) is text
            assert redactor.find_spans(text) == []
            assert redactor.contains(text) is False
            assert redactor.matched_labels(text) == []


def test_scheme_collapsed_correlation_companions_and_folded_raw_shadow() -> None:
    token = "Bearer~2cfeea2142b1"
    clean = f"Authorization: {token} :: 401"
    for rules in (
        [
            tors.Rule.builtin("legacy", "log:auth_headers"),
            tors.Rule.builtin("strict", "log:auth_headers_strict"),
        ],
        [
            tors.Rule.builtin("legacy", "log:auth_headers", stage=0),
            tors.Rule.builtin("strict", "log:auth_headers_strict", stage=1),
        ],
        [
            tors.Rule.builtin("strict", "log:auth_headers_strict", stage=1),
            tors.Rule.builtin("legacy", "log:auth_headers", stage=0),
        ],
        [
            tors.Rule.builtin(f"r{index}", f"log:{name}", stage=0)
            for index, name in enumerate(tors.LOG_RULES_ALL)
        ],
    ):
        redactor = tors.CompiledRedactor(rules)
        out = redactor.scrub(clean)
        assert out is clean, [rule["name"] for rule in rules]
        assert redactor.find_spans(clean) == [], [rule["name"] for rule in rules]

    obfuscated = "Authorization: Bearer\u200b~2cfeea2142b1 :: 401"
    all_redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", "log:all")]
    )
    raw = all_redactor.scrub(obfuscated)
    folded = all_redactor.scrub_folded(
        obfuscated, mode="nfkc_default_ignorable"
    )
    assert raw == "Authorization: ***"
    assert folded == "Authorization: ***"
    assert all_redactor.scrub(raw) is raw
    assert all_redactor.scrub_folded(
        folded, mode="nfkc_default_ignorable"
    ) == folded
    assert all_redactor.find_spans(obfuscated) == [
        {"start": 15, "end": 42, "rule": "auth", "label": "auth"}
    ]
    assert all_redactor.find_spans_folded(
        obfuscated, mode="nfkc_default_ignorable"
    ) == [
        {"start": 15, "end": 42, "rule": "auth", "label": "auth"}
    ]


@pytest.mark.parametrize(
    ("text", "expected", "secret"),
    [
        (
            "?authorization=Bearer~2cfeea2142b1 :: 401SECRET",
            "?authorization=Bearer~2cfeea2142b1 ***",
            "401SECRET",
        ),
        (
            "?authorization=Bearer~2cfeea2142b1 Bearer secret_token_123456",
            "?authorization=Bearer~2cfeea2142b1 ***",
            "secret_token_123456",
        ),
        (
            "?authorization=AKIA~0123456789ab aws_secret",
            "?authorization=AKIA~0123456789ab ***",
            "aws_secret",
        ),
        (
            "?authorization=AKIA~0123456789ab, hunter2secret",
            "?authorization=AKIA~0123456789ab, ***",
            "hunter2secret",
        ),
        (
            "?api_key=github~0123456789ab trailing",
            "?api_key=github~0123456789ab ***",
            "trailing",
        ),
    ],
    ids=[
        "malformed-status",
        "nested-scheme",
        "non-scheme-prose",
        "non-scheme-record",
        "api-key-non-scheme",
    ],
)
def test_uri_query_correlation_guards_emit_compiled_suffix_spans(
    text: str, expected: str, secret: str
) -> None:
    specs = (
        ("log:api_key_headers", "log:all")
        if text.startswith("?api_key=")
        else ("log:auth_headers_strict", "log:all")
    )
    for spec in specs:
        redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", spec)])

        out = redactor.scrub(text)

        assert out == expected, spec
        assert secret not in out, spec
        start = text.index(secret)
        end = start + len(secret)
        assert any(
            span["start"] <= start and span["end"] >= end
            for span in redactor.find_spans(text)
        ), spec
        assert redactor.scrub(out) == out, spec


def test_builtin_uri_userinfo_passwordless_masks_a_colon_free_authority() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("passwordless", "log:uri_userinfo_passwordless")]
    )

    text = "https://token@h postgres://worker@db:5432/p"
    masked = "https://***@h postgres://***@db:5432/p"
    assert redactor.scrub(text) == masked
    assert redactor.scrub(text) == tors.scrub_log_text(
        text, ["uri_userinfo_passwordless"]
    )
    report = redactor.scrub_report(text)
    assert [(span["start"], span["end"]) for span in report["spans"]] == [
        (8, 13),
        (27, 33),
    ]
    # The password rule owns every colon-bearing authority, and the full lane
    # keeps its wider verdict on the same text.
    for untouched in [
        "https://user:pass@host",
        "https://u:p@ss@host",
        "https://@host",
        "https://example.com:8080/api",
    ]:
        assert redactor.scrub(untouched) is untouched, untouched
        assert redactor.find_spans(untouched) == [], untouched
    narrow = tors.CompiledRedactor([tors.Rule.builtin("userinfo", "log:uri_userinfo")])
    assert narrow.scrub("https://token@host") == "https://token@host"


_COMPOSITE_LOG_TEXT = st.lists(
    st.sampled_from(
        [
            "Authorization: Bearer ",
            "Bearer ",
            "bearer ",
            "BEARER ",
            "Basic ",
            "Token ",
            "ab1234",
            "ab123",
            "abc.def",
            "abCdef",
            "secretword",
            "status-secret",
            "a123456789012345",
            "***",
            "https://token@h",
            "postgres://u:pw@h",
            " ",
            "\t",
            "\n",
            ":",
            "=",
            ",",
            "'",
            '"',
            '\\"',
            "access_token",
            "password",
            "realm",
            "dG9rZW4",
            '="x"',
            '= "x"',
            '" next',
            "é",
            "\u093e",
        ]
    ),
    max_size=16,
)


@given(_COMPOSITE_LOG_TEXT)
@settings(max_examples=100, deadline=None)
def test_log_builtins_match_the_scrub_chain_on_composite_text(
    pieces: list[str],
) -> None:
    # Nested schemes and rejected prefixes exercise the redactor's overlap
    # resolution, not just the scanners' isolated headline shapes.
    text = "".join(pieces)
    bearer_redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("bearer", "log:bare_bearer")]
    )
    userinfo_redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("userinfo_full", "log:uri_userinfo_full")]
    )
    auth_redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", "log:auth_headers")]
    )
    auth_bearer_redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("auth", "log:auth_headers"),
            tors.Rule.builtin("bearer", "log:bare_bearer"),
        ]
    )
    for rules, redactor in (
        (["bare_bearer"], bearer_redactor),
        (["uri_userinfo_full"], userinfo_redactor),
        (["auth_headers", "bare_bearer"], auth_bearer_redactor),
    ):
        assert redactor.scrub(text) == tors.scrub_log_text(text, rules), rules

    # Across this generated agreement class, the three-rule composite redactor
    # matches `scrub_log_text`, stays idempotent on both surfaces, and covers
    # every single-rule span monotonically.
    composite_rules = ["uri_userinfo_full", "auth_headers", "bare_bearer"]
    composite_redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("userinfo_full", "log:uri_userinfo_full"),
            tors.Rule.builtin("auth", "log:auth_headers"),
            tors.Rule.builtin("bearer", "log:bare_bearer"),
        ]
    )
    redactor_out = composite_redactor.scrub(text)
    chain_out = tors.scrub_log_text(text, composite_rules)
    assert redactor_out == chain_out, text
    assert composite_redactor.scrub(redactor_out) == redactor_out
    assert tors.scrub_log_text(chain_out, composite_rules) == chain_out

    composite_spans = [
        (span["start"], span["end"]) for span in composite_redactor.find_spans(text)
    ]
    for single_name, single_redactor in (
        ("bare_bearer", bearer_redactor),
        ("uri_userinfo_full", userinfo_redactor),
        ("auth_headers", auth_redactor),
    ):
        for span in single_redactor.find_spans(text):
            s, e = span["start"], span["end"]
            assert any(rs <= s and e <= re for rs, re in composite_spans), (
                single_name,
                (s, e),
                composite_spans,
                text,
            )


@pytest.mark.parametrize(
    "allow_exact",
    [(), ("status-secret", "ab1234")],
    ids=["unfiltered", "with-exemptions"],
)
@given(pieces=_COMPOSITE_LOG_TEXT)
@settings(max_examples=100, deadline=None)
def test_log_all_preset_matches_its_expanded_builtin_rules(
    pieces: list[str], allow_exact: tuple[str, ...]
) -> None:
    """The fused preset and its individual rules resolve the same spans."""
    text = "".join(pieces)
    preset = tors.CompiledRedactor(
        [tors.Rule.builtin("family", "log:all", allow_exact=allow_exact)]
    )
    expanded = tors.CompiledRedactor(
        [
            tors.Rule.builtin(name, f"log:{name}", allow_exact=allow_exact)
            for name in tors.LOG_RULES_ALL
        ]
    )

    assert preset.scrub(text) == expanded.scrub(text), text
    preset_spans = preset.find_spans(text)
    expanded_spans = expanded.find_spans(text)
    assert [(s["start"], s["end"]) for s in preset_spans] == [
        (s["start"], s["end"]) for s in expanded_spans
    ], text


@pytest.mark.parametrize(
    "text",
    [
        "'Authorization: Bearer 'Authorization: Bearer ",
        "'Authorization: Bearer 'Authorization: Bearer Authorization: Bearer '",
        "'Authorization: Bearer 'Bearer Authorization: Bearer ",
        "'Authorization: Bearer 'Authorization: Bearer '",
        "'Authorization: Bearer 'Authorization: Bearer 'ab1234",
        "'Authorization: Bearer 'Authorization: Bearer 'Bearer ",
        "Authorization: Bearer ,Authorization: Bearer ",
        "Authorization: Bearer ***Authorization: Bearer ",
        'Authorization: Bearer éAuthorization: Bearer Authorization: Bearer " next" next',
    ],
)
def test_log_all_preset_matches_expanded_on_adjacent_quoted_empty_bearer_frames(
    text: str,
) -> None:
    preset = tors.CompiledRedactor([tors.Rule.builtin("family", "log:all")])
    expanded = tors.CompiledRedactor(
        [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
    )

    assert [(s["start"], s["end"]) for s in preset.find_spans(text)] == [
        (s["start"], s["end"]) for s in expanded.find_spans(text)
    ]
    preset_out = preset.scrub(text)
    assert preset_out == expanded.scrub(text)
    assert preset.scrub(preset_out) == preset_out
    assert expanded.scrub(preset_out) == preset_out


@pytest.mark.parametrize(
    "text",
    [
        "'Authorization: Bearer 'Authorization: Bearer ",
        "'Authorization: Bearer 'Authorization: Bearer '",
        "'Authorization: Bearer 'Authorization: Bearer 'Authorization: Bearer ",
        "Authorization: Bearer ,Authorization: Bearer ",
        "Authorization: Bearer ***Authorization: Bearer ",
    ],
)
def test_standalone_auth_headers_adjacent_empty_frames_are_fixed_points(
    text: str,
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", "log:auth_headers")])

    assert redactor.scrub(text) == text
    assert redactor.scrub(redactor.scrub(text)) == text
    assert tors.scrub_log_text(text, ["auth_headers"]) == text


_PRIVATE_KEY_BLOCK = "-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----"


@pytest.mark.parametrize(
    ("spec", "rule_name", "text", "expected", "second_call", "spans", "anchor", "secrets"),
    [
        (
            "log:all",
            "all",
            "Authorization: Bearer x-api-key: secret123",
            "Authorization: Bearer x-api-key: ***",
            "Authorization: Bearer x-api-key: ***",
            [(33, 42)],
            "x-api-key: ***",
            ("secret123",),
        ),
        (
            "log:all",
            "all",
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
            "Authorization: Bearer Cookie: ***",
            [(30, 43)],
            "Cookie: ***",
            ("sid=secret123",),
        ),
        (
            "log:all",
            "all",
            "Authorization: proxy_authorization : secret123",
            "Authorization: proxy_authorization : ***",
            "Authorization: proxy_authorization : ***",
            [(37, 46)],
            "proxy_authorization : ***",
            ("secret123",),
        ),
        (
            "log:all",
            "all",
            f"Authorization: Bearer tok/{_PRIVATE_KEY_BLOCK}",
            "Authorization: Bearer ***/***",
            "Authorization: Bearer ***",
            [(22, 25), (26, 84)],
            None,
            ("tok", "BODY"),
        ),
        (
            "log:default",
            "default",
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
            "Authorization: Bearer Cookie: ***",
            [(30, 43)],
            "Cookie: ***",
            ("sid=secret123",),
        ),
        (
            "log:default",
            "default",
            "Authorization: Bearer access_token: secret123",
            "Authorization: Bearer access_token: ***",
            "Authorization: Bearer access_token: ***",
            [(36, 45)],
            "access_token: ***",
            ("secret123",),
        ),
        (
            "log:default",
            "default",
            f"Authorization: Bearer tok/{_PRIVATE_KEY_BLOCK}",
            "Authorization: Bearer ***/***",
            "Authorization: Bearer ***",
            [(22, 25), (26, 84)],
            None,
            ("tok", "BODY"),
        ),
        (
            "log:default",
            "default",
            "Authorization: Bearer x-api-key:secret123",
            "Authorization: Bearer ***",
            "Authorization: Bearer ***",
            [(22, 41)],
            None,
            ("secret123",),
        ),
        (
            "log:default",
            "default",
            "Authorization: Bearer x-api-key=secret123",
            "Authorization: Bearer ***",
            "Authorization: Bearer ***",
            [(22, 41)],
            None,
            ("secret123",),
        ),
        (
            "log:default",
            "default",
            "Authorization: Bearer Authorization=opaque_tok",
            "Authorization: Bearer ***",
            "Authorization: Bearer ***",
            [(22, 46)],
            None,
            ("opaque_tok",),
        ),
    ],
    ids=[
        "all-api-key-anchor",
        "all-cookie-anchor",
        "all-proxy-authorization-anchor",
        "all-mid-value-pem",
        "default-cookie-anchor",
        "default-oauth-anchor",
        "default-mid-value-pem",
        "default-unspaced-api-key-colon",
        "default-unspaced-api-key-equals",
        "default-nested-authorization-equals",
    ],
)
def test_log_presets_preserve_owner_anchors_across_scan_surfaces(
    spec: str,
    rule_name: str,
    text: str,
    expected: str,
    second_call: str,
    spans: list[tuple[int, int]],
    anchor: str | None,
    secrets: tuple[str, ...],
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin(rule_name, spec)])
    out = redactor.scrub(text)

    assert out == expected
    assert redactor.scrub(out) == second_call
    assert redactor.scrub(second_call) == second_call
    expected_spans = [
        {"start": start, "end": end, "rule": rule_name, "label": rule_name}
        for start, end in spans
    ]
    report = redactor.scrub_report(text)
    assert report == {
        "text": expected,
        "counts": {rule_name: len(spans)},
        "spans": expected_spans,
    }
    assert redactor.find_spans(text) == expected_spans
    assert redactor.contains(text) is True
    assert redactor.matched_labels(text) == [rule_name]
    assert redactor.scrub_folded(text) == expected
    assert redactor.find_spans_folded(text) == expected_spans
    assert redactor.contains_folded(text) is True
    assert redactor.matched_labels_folded(text) == [rule_name]
    if anchor is not None:
        assert anchor in out
    for secret in secrets:
        assert secret not in out, (text, secret)


@pytest.mark.parametrize(
    ("text", "expected", "second_call", "anchor", "secrets"),
    [
        (
            "Authorization: Bearer x-api-key: secret123",
            "Authorization: Bearer x-api-key: ***",
            "Authorization: Bearer x-api-key: ***",
            "x-api-key: ***",
            ("secret123",),
        ),
        (
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
            "Authorization: Bearer Cookie: ***",
            "Cookie: ***",
            ("sid=secret123",),
        ),
        (
            "Authorization: Token x-api-key: secret123",
            "Authorization: Token x-api-key: ***",
            "Authorization: Token x-api-key: ***",
            "x-api-key: ***",
            ("secret123",),
        ),
        (
            "Authorization: Basic Cookie: sid=secret123",
            "Authorization: Basic Cookie: ***",
            "Authorization: Basic Cookie: ***",
            "Cookie: ***",
            ("sid=secret123",),
        ),
        (
            "Authorization: DPoP x-api-key: secret123",
            "Authorization: DPoP x-api-key: ***",
            "Authorization: DPoP x-api-key: ***",
            "x-api-key: ***",
            ("secret123",),
        ),
        (
            "Authorization: DPoP Cookie: sid=secret123",
            "Authorization: DPoP Cookie: ***",
            "Authorization: DPoP Cookie: ***",
            "Cookie: ***",
            ("sid=secret123",),
        ),
        (
            "Authorization: proxy_authorization : secret123",
            "Authorization: proxy_authorization : ***",
            "Authorization: proxy_authorization : ***",
            "proxy_authorization : ***",
            ("secret123",),
        ),
        (
            f"Authorization: Bearer tok/{_PRIVATE_KEY_BLOCK}",
            "Authorization: Bearer ***/***",
            "Authorization: Bearer ***",
            None,
            ("tok", "BODY"),
        ),
        (
            "(Authorization: Bearer abcdef123456)",
            "(Authorization: Bearer ***)",
            "(Authorization: Bearer ***)",
            "(Authorization: Bearer ***)",
            ("abcdef123456",),
        ),
    ],
    ids=[
        "bearer-api-key",
        "bearer-cookie",
        "token-api-key",
        "basic-cookie",
        "dpop-api-key",
        "dpop-cookie",
        "proxy-authorization-spaced",
        "mid-value-pem",
        "outer-closer",
    ],
)
def test_expanded_all_builtins_match_log_all_on_auth_composition_cases(
    text: str,
    expected: str,
    second_call: str,
    anchor: str | None,
    secrets: tuple[str, ...],
) -> None:
    preset = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    expanded = tors.CompiledRedactor(
        [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
    )

    for redactor in (preset, expanded):
        out = redactor.scrub(text)
        assert out == expected
        assert redactor.scrub(out) == second_call
        assert redactor.scrub(second_call) == second_call
        for secret in secrets:
            assert secret not in out, (text, secret)
        if anchor is not None:
            assert anchor in out
    assert [
        (span["start"], span["end"]) for span in preset.find_spans(text)
    ] == [
        (span["start"], span["end"]) for span in expanded.find_spans(text)
    ]


@pytest.mark.parametrize(
    ("rules", "text", "expected", "spans", "rule_name", "anchor", "secrets"),
    [
        (
            [
                tors.Rule.builtin("auth", "log:auth_headers"),
                tors.Rule.builtin("cookie", "log:cookie_headers"),
            ],
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
            [(30, 43)],
            "cookie",
            "Cookie: ***",
            ("sid=secret123",),
        ),
        (
            [
                tors.Rule.builtin("auth", "log:auth_headers"),
                tors.Rule.builtin("keys", "log:api_key_headers"),
            ],
            "Authorization: Bearer x-api-key: secret123",
            "Authorization: Bearer x-api-key: ***",
            [(33, 42)],
            "keys",
            "x-api-key: ***",
            ("secret123",),
        ),
        (
            [
                tors.Rule.builtin("ext", "log:auth_headers_extended"),
                tors.Rule.builtin("oauth", "log:oauth_tokens"),
            ],
            "Authorization: DPoP access_token: secret123",
            "Authorization: DPoP access_token: ***",
            [(34, 43)],
            "oauth",
            "access_token: ***",
            ("secret123",),
        ),
        (
            [
                tors.Rule.builtin("auth", "log:auth_headers", stage=0),
                tors.Rule.builtin("cookie", "log:cookie_headers", stage=1),
            ],
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
            [(30, 43)],
            "cookie",
            "Cookie: ***",
            ("sid=secret123",),
        ),
        (
            [
                tors.Rule.builtin("auth", "log:auth_headers", stage=0),
                tors.Rule.builtin("ext", "log:auth_headers_extended", stage=1),
                tors.Rule.builtin("strict", "log:auth_headers_strict", stage=2),
                tors.Rule.builtin("cookie", "log:cookie_headers", stage=3),
            ],
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
            [(30, 43)],
            "cookie",
            "Cookie: ***",
            ("sid=secret123",),
        ),
        (
            [
                tors.Rule.builtin("auth", "log:auth_headers", stage=0),
                tors.Rule.builtin("oauth", "log:oauth_tokens", stage=1),
            ],
            "Authorization: Bearer access_token: secret123",
            "Authorization: Bearer access_token: ***",
            [(36, 45)],
            "oauth",
            "access_token: ***",
            ("secret123",),
        ),
    ],
    ids=[
        "same-stage-auth-cookie",
        "same-stage-auth-api-key",
        "same-stage-extended-oauth",
        "staged-auth-cookie",
        "staged-auth-extended-strict-cookie",
        "staged-auth-oauth",
    ],
)
def test_composed_auth_builtins_preserve_owner_anchors_across_scan_surfaces(
    rules: list[dict[str, object]],
    text: str,
    expected: str,
    spans: list[tuple[int, int]],
    rule_name: str,
    anchor: str,
    secrets: tuple[str, ...],
) -> None:
    redactor = tors.CompiledRedactor(rules)
    out = redactor.scrub(text)

    assert out == expected
    assert redactor.scrub(out) == expected
    expected_spans = [
        {"start": start, "end": end, "rule": rule_name, "label": rule_name}
        for start, end in spans
    ]
    report = redactor.scrub_report(text)
    assert report == {
        "text": expected,
        "counts": {rule_name: len(spans)},
        "spans": expected_spans,
    }
    assert redactor.find_spans(text) == expected_spans
    assert redactor.contains(text) is True
    assert redactor.matched_labels(text) == [rule_name]
    assert redactor.scrub_folded(text) == expected
    assert redactor.find_spans_folded(text) == expected_spans
    assert redactor.contains_folded(text) is True
    assert redactor.matched_labels_folded(text) == [rule_name]
    assert anchor in out
    for secret in secrets:
        assert secret not in out, (text, secret)


@pytest.mark.parametrize(
    ("text", "expected", "masked", "extended_masked"),
    [
        (
            '{"msg": "Authorization: Bearer ""Zq9SecretMarker"}',
            '{"msg": "Authorization: Bearer ***"}',
            '""Zq9SecretMarker',
            None,
        ),
        (
            'Authorization: CustomScheme "" TOPSECRET123',
            "Authorization: ***",
            'CustomScheme "" TOPSECRET123',
            '"" TOPSECRET123',
        ),
    ],
    ids=["empty-wrapper-known-scheme", "empty-quote-unknown-scheme"],
)
def test_empty_quote_builtins_agree_across_compiled_scan_surfaces(
    text: str, expected: str, masked: str, extended_masked: str | None
) -> None:
    strict = tors.CompiledRedactor(
        [tors.Rule.builtin("credential", "log:auth_headers_strict")]
    )
    start = text.index(masked)
    strict_spans = [
        {
            "start": start,
            "end": start + len(masked),
            "rule": "credential",
            "label": "credential",
        }
    ]

    assert strict.scrub(text) == expected
    assert strict.scrub(expected) == expected
    assert strict.find_spans(text) == strict_spans
    assert strict.scrub_report(text) == {
        "text": expected,
        "counts": {"credential": 1},
        "spans": strict_spans,
    }
    assert strict.scrub_folded(text) == expected
    assert strict.find_spans_folded(text) == strict_spans

    preset = tors.CompiledRedactor([tors.Rule.builtin("family", "log:all")])
    expanded = tors.CompiledRedactor(
        [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
    )
    assert preset.scrub(text) == expanded.scrub(text) == expected
    assert [(span["start"], span["end"]) for span in preset.find_spans(text)] == [
        (span["start"], span["end"]) for span in expanded.find_spans(text)
    ]

    staged = tors.CompiledRedactor(
        [
            tors.Rule.builtin("extended", "log:auth_headers_extended", stage=0),
            tors.Rule.builtin("strict", "log:auth_headers_strict", stage=1),
        ]
    )
    staged_spans = [
        {
            "start": start,
            "end": start + len(masked),
            "rule": "strict",
            "label": "strict",
        }
    ]
    if extended_masked is not None:
        extended_start = text.index(extended_masked)
        staged_spans.append(
            {
                "start": extended_start,
                "end": extended_start + len(extended_masked),
                "rule": "extended",
                "label": "extended",
            }
        )
    assert staged.scrub(text) == expected
    assert staged.scrub(expected) == expected
    assert staged.find_spans(text) == staged_spans
    assert staged.scrub_report(text) == {
        "text": expected,
        "counts": {
            span["rule"]: 1 for span in staged_spans
        },
        "spans": staged_spans,
    }


@pytest.mark.parametrize(
    ("spec", "text", "allow_prefix"),
    [
        (
            "log:auth_headers_strict",
            'Authorization: CustomScheme ""public-a, secret-b',
            'CustomScheme ""public-',
        ),
        (
            "log:auth_headers_strict",
            'Authorization: *** ""public-a, secret-b',
            '""public-',
        ),
        (
            "log:api_key_headers",
            'x-api-key: ) ""public-a, secret-b',
            ') ""public-',
        ),
        *_PRESERVED_PREFIX_SEMICOLON_LED_CASES,
    ],
    ids=[
        "unknown-scheme",
        "preserved-prefix",
        "closer-and-empty-quote",
        *_PRESERVED_PREFIX_SEMICOLON_LED_IDS,
    ],
)
def test_empty_frame_led_credentials_stay_atomic_under_prefix_allowlists(
    spec: str, text: str, allow_prefix: str
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("credential", spec, allow_prefixes=[allow_prefix])]
    )

    assert redactor.scrub(text) == text
    assert redactor.find_spans(text) == []
    assert redactor.scrub_report(text) == {
        "text": text,
        "counts": {},
        "spans": [],
    }
    assert redactor.scrub_folded(text) == text
    assert redactor.find_spans_folded(text) == []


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
def test_composed_auth_builtins_preserve_following_legacy_headers(header: str) -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("auth", "log:auth_headers"),
            tors.Rule.builtin("strict", "log:auth_headers_strict"),
        ]
    )
    text = f"Bearer abcdefghijklmnop1|{header}: Bearer opaque_tok"
    expected = f"Bearer ***|{header}: Bearer ***"

    out = redactor.scrub(text)

    assert out == expected
    assert "abcdefghijklmnop1" not in out
    assert "opaque_tok" not in out
    assert redactor.scrub(out) == expected


@pytest.mark.parametrize(
    "header",
    [
        "X-Authori\u200bzation",
        "X-Forwarded-Authori\u200bzation",
        "Authorİzati\u200bon",
        "Authorızati\u200bon",
        "proxy_authorızati\u200bon",
    ],
    ids=[
        "hyphen-prefixed",
        "forwarded-authorization",
        "unicode-upper-i",
        "unicode-dotless-i",
        "unicode-proxy-authorization",
    ],
)
def test_folded_composed_auth_preserves_repaired_legacy_headers(header: str) -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("auth", "log:auth_headers"),
            tors.Rule.builtin("strict", "log:auth_headers_strict"),
        ]
    )
    text = f"Authorization: Bearer abcdef123456\n{header}: Bearer opaque_tok"
    expected = f"Authorization: Bearer ***\n{header}: Bearer ***"
    assert "opaque_tok" in redactor.scrub(text)

    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "abcdef123456" not in out
    assert "opaque_tok" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == expected
    spans = redactor.find_spans_folded(text, mode="nfkc_default_ignorable")
    secret_start = text.index("opaque_tok")
    assert any(
        span["start"] == secret_start and span["end"] == secret_start + len("opaque_tok")
        for span in spans
    )


@pytest.mark.parametrize(
    "companion_spec",
    ["log:auth_headers", "log:auth_headers_extended"],
    ids=["basic", "extended"],
)
def test_an_exempt_strict_builtin_does_not_suppress_an_independent_auth_builtin(
    companion_spec: str,
) -> None:
    text = "Authorization: Bearer abcdef123456"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "strict", "log:auth_headers_strict", allow_exact=["abcdef123456"]
            ),
            tors.Rule.builtin("companion", companion_spec),
        ]
    )

    out = redactor.scrub(text)

    assert out == "Authorization: Bearer ***"
    assert "abcdef123456" not in out
    expected_spans = [
        {"start": 22, "end": 34, "rule": "companion", "label": "companion"}
    ]
    assert redactor.scrub_report(text) == {
        "text": out,
        "counts": {"companion": 1},
        "spans": expected_spans,
    }
    assert redactor.find_spans(text) == expected_spans
    assert redactor.find_spans(text, resolve_overlaps=False) == expected_spans
    assert redactor.contains(text) is True
    assert redactor.matched_labels(text) == ["companion"]
    assert redactor.scrub_folded(text) == out
    assert redactor.find_spans_folded(text) == expected_spans
    assert (
        redactor.find_spans_folded(text, resolve_overlaps=False) == expected_spans
    )
    assert redactor.contains_folded(text) is True
    assert redactor.matched_labels_folded(text) == ["companion"]
    assert redactor.scrub(out) == out


@pytest.mark.parametrize(
    "companion_spec",
    ["log:auth_headers", "log:auth_headers_extended"],
    ids=["basic", "extended"],
)
def test_an_exempt_strict_builtin_does_not_hide_a_nested_companion_secret(
    companion_spec: str,
) -> None:
    text = "Authorization: Bearer abc,Authorization: secret-token-123456"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "strict", "log:auth_headers_strict", allow_exact=["secret-token-123456"]
            ),
            tors.Rule.builtin("companion", companion_spec),
        ]
    )

    out = redactor.scrub(text)
    folded = redactor.scrub_folded(
        text.replace("Bearer", "Bear\u200ber"), mode="nfkc_default_ignorable"
    )

    assert "secret-token-123456" not in out
    assert "secret-token-123456" not in folded


def test_an_exempt_log_all_preset_does_not_hide_a_nested_companion_secret() -> None:
    text = "Authorization: Bearer abc,Authorization: secret-token-123456"
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("all", "log:all", allow_exact=["secret-token-123456"])]
    )

    out = redactor.scrub(text)
    folded = redactor.scrub_folded(
        text.replace("Bearer", "Bear\u200ber"), mode="nfkc_default_ignorable"
    )

    assert "secret-token-123456" not in out
    assert "secret-token-123456" not in folded


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Bearer ret-token-123456,Authorization:6", "Bearer ***,Authorization:***"),
        ("Bearer \u200bproxy_authorization=6", "Bearer \u200bproxy_authorization=***"),
    ],
    ids=["nested-header", "folded-header"],
)
def test_expanded_log_all_matches_fused_on_strict_frame_fallback_boundaries(
    text: str, expected: str
) -> None:
    preset = tors.CompiledRedactor([tors.Rule.builtin("family", "log:all")])
    expanded = tors.CompiledRedactor(
        [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
    )

    assert preset.scrub(text) == expanded.scrub(text) == expected
    assert [(s["start"], s["end"]) for s in preset.find_spans(text)] == [
        (s["start"], s["end"]) for s in expanded.find_spans(text)
    ]
    folded = preset.scrub_folded(text, mode="nfkc_default_ignorable")
    assert folded == expanded.scrub_folded(text, mode="nfkc_default_ignorable") == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "Proxy-Authorization:Bearer proxy_authorization=Bearer "
            "secret-token-123456,Authorization=",
            "Proxy-Authorization:Bearer *** secret-token-123456,Authorization=",
        ),
        ("Bearer \u200bAuthorization:56", "Bearer \u200bAuthorization:***"),
    ],
    ids=["extended-fallback", "folded-strict-survivor"],
)
def test_allowlisted_log_all_matches_expanded_extended_fallback(
    text: str, expected: str
) -> None:
    allow_exact = ["secret-token-123456"]
    preset = tors.CompiledRedactor(
        [tors.Rule.builtin("family", "log:all", allow_exact=allow_exact)]
    )
    expanded = tors.CompiledRedactor(
        [
            tors.Rule.builtin(name, f"log:{name}", allow_exact=allow_exact)
            for name in tors.LOG_RULES_ALL
        ]
    )

    assert preset.scrub(text) == expanded.scrub(text) == expected
    assert preset.scrub_folded(text, mode="nfkc_default_ignorable") == expanded.scrub_folded(
        text, mode="nfkc_default_ignorable"
    ) == expected
    assert [(s["start"], s["end"]) for s in preset.find_spans(text)] == [
        (s["start"], s["end"]) for s in expanded.find_spans(text)
    ]


def test_log_all_allowlist_preserves_expanded_nested_auth_resolution() -> None:
    text = "Authorization: Bearer abc,Authorization: secret-token-123456"
    allow_exact = ["not-present"]
    preset = tors.CompiledRedactor(
        [tors.Rule.builtin("all", "log:all", allow_exact=allow_exact)]
    )
    expanded = tors.CompiledRedactor(
        [
            tors.Rule.builtin(name, f"log:{name}", allow_exact=allow_exact)
            for name in tors.LOG_RULES_ALL
        ]
    )

    expected_spans = [(22, 25), (41, 60)]
    expected = "Authorization: Bearer ***,Authorization: ***"
    assert [(s["start"], s["end"]) for s in preset.find_spans(text)] == [
        (s["start"], s["end"]) for s in expanded.find_spans(text)
    ] == expected_spans
    assert preset.scrub(text) == expanded.scrub(text) == expected

    folded = text.replace("Bearer", "Bear\u200ber")
    folded_expected = "Authorization: ***,Authorization: ***"
    folded_spans = [(15, 26), (42, 61)]
    assert preset.scrub_folded(folded) == expanded.scrub_folded(folded) == folded_expected
    assert [(s["start"], s["end"]) for s in preset.find_spans_folded(folded)] == [
        (s["start"], s["end"]) for s in expanded.find_spans_folded(folded)
    ] == folded_spans


def test_strict_auth_subsumption_preserves_independent_preset_lanes() -> None:
    text = "Authorization: Bearer Cookie: sid=secret123"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("strict", "log:auth_headers_strict"),
            tors.Rule.builtin("default", "log:default"),
        ]
    )

    out = redactor.scrub(text)

    assert out == "Authorization: Bearer Cookie: ***"
    assert "secret123" not in out
    assert redactor.scrub(out) == out


@pytest.mark.parametrize("scheme", ["", "Bearer "], ids=["schemeless", "bearer"])
def test_strict_auth_subsumption_does_not_override_independent_lane_priority(
    scheme: str,
) -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0." + "A" * 43
    text = f"Authorization: {scheme}{jwt}"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "strict",
                "log:auth_headers_strict",
                replace=tors.Replace.literal("[strict]"),
            ),
            tors.Rule.builtin(
                "default",
                "log:default",
                priority=10,
                replace=tors.Replace.literal("[default]"),
            ),
        ]
    )

    out = redactor.scrub(text)

    # The default preset's higher priority wins without strict subsumption
    # discarding its independent JWT lane.
    assert out == "Authorization: [default]"
    assert redactor.find_spans(text)[0]["rule"] == "default"


def test_folded_fire_predicates_project_strict_auth_companions_without_allowlists() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("strict", "log:auth_headers_strict"),
            tors.Rule.builtin("companion", "log:auth_headers"),
        ]
    )
    for text in (
        "Authori\u200bzation: Bearer abcdef123456",
        "Authori\u200bzation: Bearer abcdef1234567890",
    ):
        mode = "nfkc_default_ignorable"
        out = redactor.scrub_folded(text, mode=mode)
        assert out == "Authori\u200bzation: Bearer ***"
        spans = redactor.find_spans_folded(text, mode=mode, resolve_overlaps=False)
        assert [s["label"] for s in spans] == ["strict"]
        assert redactor.contains_folded(text, mode=mode) is True
        assert redactor.matched_labels_folded(text, mode=mode) == ["strict"]


@pytest.mark.parametrize(
    "preset",
    ["log:default", "log:all", "log:auth_headers"],
    ids=["default", "all", "auth-headers"],
)
def test_compiled_redactor_preserves_nested_legacy_auth_anchors(preset: str) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", preset)])
    for text, legacy_expected in (
        (
            "Authorization: Bearer X-Authorization: Basic secret123",
            "Authorization: Bearer X-Authorization: Basic ***",
        ),
        (
            "Authorization: Bearer Author\u0130zation: Basic secret123",
            "Authorization: Bearer Author\u0130zation: Basic ***",
        ),
    ):
        expected = (
            "Authorization: Bearer ***" if preset == "log:all" else legacy_expected
        )
        raw = redactor.scrub(text)
        assert raw == expected
        assert "secret123" not in raw
        assert redactor.scrub(raw) == raw
        folded = redactor.scrub_folded(text, mode="nfkc_default_ignorable")
        assert folded == expected
        assert redactor.scrub_folded(folded, mode="nfkc_default_ignorable") == folded
    text = "Authorization: Bearer Authorization: Basic secret123"
    expected = "Authorization: Bearer Authorization: Basic ***"
    raw = redactor.scrub(text)
    assert raw == expected
    assert "secret123" not in raw
    assert redactor.scrub(raw) == raw
    folded = redactor.scrub_folded(text, mode="nfkc_default_ignorable")
    assert folded == expected
    assert redactor.scrub_folded(folded, mode="nfkc_default_ignorable") == folded

    deleted_nl_x = "Authorization: Bearer\nX-Authorization: Basic secret123"
    want_nl_x = (
        "Authorization: ***\nX-Authorization: Basic ***"
        if preset == "log:all"
        else "Authorization: Bearer\nX-Authorization: Basic ***"
    )
    assert redactor.scrub(deleted_nl_x) == want_nl_x
    assert redactor.scrub_folded(deleted_nl_x, mode="ascii_printable") == want_nl_x
    deleted_nl_uni = "Authorization: Bearer\nAuthor\u0130zation: Basic secret123"
    want_nl_uni = (
        "Authorization: ***\nAuthor\u0130zation: Basic ***"
        if preset == "log:all"
        else "Authorization: Bearer\nAuthor\u0130zation: Basic ***"
    )
    assert redactor.scrub(deleted_nl_uni) == want_nl_uni
    assert redactor.scrub_folded(deleted_nl_uni, mode="renderless") == want_nl_uni


def test_compiled_redactor_handles_legacy_boundary_wrapper_closer_and_long_hyphen_folded() -> None:
    all_redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    glued = "Authorization: Bearer \\cAuthor\u0131zation=Basic Basic secret123"
    assert all_redactor.scrub(glued) == "Authorization: Bearer ***"
    assert (
        all_redactor.scrub_folded(glued, mode="nfkc_default_ignorable")
        == "Authorization: Bearer ***"
    )

    for text, expected in (
        ('"Authorization: "Basic secret123', '"Authorization: "Basic ***'),
        ('x-api-key: "Authorization: "Basic secret123', "x-api-key: ***"),
        ('"Proxy-Authorization: "Basic secret123', '"Proxy-Authorization: "Basic ***'),
        ('{"msg": "Authorization: "}', '{"msg": "Authorization: "}'),
        (
            '{"msg": "Authorization: "} Basic secret123',
            '{"msg": "Authorization: "} Basic secret123',
        ),
    ):
        assert all_redactor.scrub(text) == expected

    default_redactor = tors.CompiledRedactor([tors.Rule.builtin("def", "log:default")])
    for text, expected in (
        (
            "Authorization: Bearer abc\nAuthorization: Basic secret123",
            "Authorization: Bearer ***\nAuthorization: Basic ***",
        ),
        (
            "Authorization: Bearer abc\nAuthorization=Basic secret123",
            "Authorization: Bearer ***\nAuthorization=Basic ***",
        ),
        (
            "Authorization: Bearer abc\nproxy_authorization: Basic secret123",
            "Authorization: Bearer ***\nproxy_authorization: Basic ***",
        ),
    ):
        assert default_redactor.scrub_folded(text, mode="renderless") == expected
    assert (
        all_redactor.scrub_folded(
            "Authorization: Bearer abc\nAuthor\u0131zation: Basic secret123",
            mode="renderless",
        )
        == "Authorization: Bearer ***\nAuthor\u0131zation: Basic ***"
    )

    long_folded_hdr = "X-Very-Long-Custom-Prefix-Authori\u200bzation"
    for redactor, long_expected in (
        (
            default_redactor,
            (
                f"Authorization: Bearer {long_folded_hdr}: Basic ***",
                f"Authorization: Bearer ***|{long_folded_hdr}: Basic ***",
            ),
        ),
        (
            all_redactor,
            (
                "Authorization: Bearer ***",
                "Authorization: Bearer ***",
            ),
        ),
    ):
        for text, expected in zip(
            (
                f"Authorization: Bearer {long_folded_hdr}: Basic secret123",
                f"Authorization: Bearer tok|{long_folded_hdr}: Basic secret123",
            ),
            long_expected,
            strict=True,
        ):
            out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")
            assert out == expected
            assert "secret123" not in out
        nl_long = (
            "Authorization: Bearer abc\n"
            "X-Very-Long-Custom-Prefix-Authorization: Basic secret123"
        )
        assert redactor.scrub_folded(nl_long, mode="renderless") == (
            "Authorization: Bearer ***\nX-Very-Long-Custom-Prefix-Authorization: Basic ***"
        )


def test_staged_folded_splice_resets_cache_for_later_stage_spans_and_labels() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("auth", "log:auth_headers", stage=0),
            tors.Rule.builtin("cookie", "log:cookie_headers", stage=1),
        ]
    )
    text = "Authorization: Bearer abcdef1234567890 Co\u200bokie: sid=secret123"
    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")
    assert out == "Authorization: Bearer *** Co\u200bokie: ***"
    assert redactor.find_spans_folded(text, mode="nfkc_default_ignorable") == [
        {"start": 22, "end": 38, "rule": "auth", "label": "auth"},
        {"start": 48, "end": 61, "rule": "cookie", "label": "cookie"},
    ]
    assert redactor.matched_labels_folded(text, mode="nfkc_default_ignorable") == [
        "auth",
        "cookie",
    ]


def test_an_exempt_strict_builtin_allows_a_folded_auth_companion() -> None:
    text = "Authori\u200bzation: Bearer abcdef123456"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "strict", "log:auth_headers_strict", allow_exact=["abcdef123456"]
            ),
            tors.Rule.builtin("companion", "log:auth_headers"),
        ]
    )

    out = redactor.scrub_folded(text)

    assert out == "Authori\u200bzation: Bearer ***"
    assert "abcdef123456" not in out
    assert redactor.find_spans_folded(text, resolve_overlaps=False) == [
        {"start": 23, "end": 35, "rule": "companion", "label": "companion"}
    ]
    assert redactor.contains_folded(text) is True
    assert redactor.matched_labels_folded(text) == ["companion"]
    assert redactor.scrub_folded(out) == out


@pytest.mark.parametrize(
    ("allow_exact", "expected", "labels", "contains", "spans"),
    [
        (["secret123"], "Authorization: Bearer x-api-key: secret123", [], False, []),
        (
            ["x-api-key:"],
            "Authorization: Bearer x-api-key: ***",
            ["all"],
            True,
            [(33, 42)],
        ),
    ],
    ids=["secret-exact-exempts", "anchor-exact-keeps-secret-masked"],
)
def test_log_all_allowlists_preserve_anchor_ownership(
    allow_exact: list[str],
    expected: str,
    labels: list[str],
    contains: bool,
    spans: list[tuple[int, int]],
) -> None:
    text = "Authorization: Bearer x-api-key: secret123"
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("all", "log:all", allow_exact=allow_exact)]
    )
    out = redactor.scrub(text)

    assert out == expected
    assert redactor.scrub(out) == out
    expected_spans = [
        {"start": start, "end": end, "rule": "all", "label": "all"}
        for start, end in spans
    ]
    report = redactor.scrub_report(text)
    assert report == {
        "text": expected,
        "counts": {"all": len(spans)} if spans else {},
        "spans": expected_spans,
    }
    assert redactor.find_spans(text) == expected_spans
    assert redactor.contains(text) is contains
    assert redactor.matched_labels(text) == labels
    assert redactor.scrub_folded(text) == expected
    assert redactor.matched_labels_folded(text) == labels
    assert redactor.contains_folded(text) is contains


@pytest.mark.parametrize(
    ("spec", "text", "expected", "secret"),
    [
        (
            "log:auth_headers",
            "Authorization: Bearer Cookie:sid=secret123",
            "Authorization: Bearer ***",
            "sid=secret123",
        ),
        (
            "log:auth_headers",
            "Authorization: Bearer x-api-key:secret123",
            "Authorization: Bearer ***",
            "secret123",
        ),
        (
            "log:auth_headers_extended",
            "Authorization: DPoP access_token:secret123",
            "Authorization: DPoP ***",
            "secret123",
        ),
        (
            "log:auth_headers_extended",
            "Authorization: DPoP x-api-key:secret123",
            "Authorization: DPoP ***",
            "secret123",
        ),
    ],
    ids=[
        "auth-headers-cookie",
        "auth-headers-api-key",
        "auth-headers-extended-oauth",
        "auth-headers-extended-api-key",
    ],
)
def test_standalone_compiled_auth_builtins_keep_masking_anchor_shaped_values(
    spec: str, text: str, expected: str, secret: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", spec)])
    out = redactor.scrub(text)

    assert out == expected
    assert redactor.scrub(out) == out
    assert secret not in out
    assert redactor.contains(text) is True
    assert redactor.matched_labels(text) == ["auth"]


def test_composed_auth_and_secret_builtins_converge_across_rounds() -> None:
    rules = [
        tors.Rule.builtin("auth", "log:auth_headers", stage=0),
        tors.Rule.builtin("secret", "log:secret_tokens", stage=1),
    ]
    text = f"Authorization: Bearer tok/{_PRIVATE_KEY_BLOCK}"
    single = tors.CompiledRedactor(rules)
    assert single.scrub(text) == "Authorization: Bearer ***/***"

    converged = tors.CompiledRedactor(rules, max_rounds=2)
    out = converged.scrub(text)
    assert out == "Authorization: Bearer ***"
    assert converged.scrub(out) == out
    assert "BODY" not in out
    assert "tok/" not in out
    expected_spans = [
        {"start": 22, "end": 25, "rule": "auth", "label": "auth"},
        {"start": 22, "end": 84, "rule": "auth", "label": "auth"},
        {"start": 26, "end": 84, "rule": "secret", "label": "secret"},
    ]
    report = converged.scrub_report(text)
    assert report == {
        "text": out,
        "counts": {"auth": 2, "secret": 1},
        "spans": expected_spans,
    }
    assert converged.find_spans(text) == expected_spans
    assert converged.contains(text) is True
    assert converged.matched_labels(text) == ["auth", "secret"]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            'Authorization: Bearer Cookie: "sid=secret123"\u200b',
            "Authorization: Bearer ***",
        ),
        (
            'Authorization: Bearer access_token: "secret123"\u200b',
            "Authorization: Bearer ***",
        ),
        (
            'Authorization: Bearer x-api-key: "secret123"\u200b',
            "Authorization: Bearer ***",
        ),
    ],
    ids=["cookie", "oauth", "api-key"],
)
def test_folded_owner_anchors_keep_quoted_value_redaction_geometry(
    text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    assert redactor.scrub(text) == expected

    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "secret123" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == expected
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable"
    ) == redactor.find_spans(text)


def test_folded_legacy_auth_anchor_reconciliation_survives_api_key_companion() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("auth", "log:auth_headers"),
            tors.Rule.builtin("keys", "log:api_key_headers"),
        ]
    )
    text = (
        "Authorization: Bearer X-Authori\u200bzation: Basic secret123\n"
        "x-api-key: X-Authori\u200bzation: Basic secret456"
    )
    expected = (
        "Authorization: Bearer X-Authori\u200bzation: Basic ***\n"
        "x-api-key: ***"
    )

    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "secret123" not in out
    assert "secret456" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == expected
    spans = redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable", resolve_overlaps=False
    )
    assert {span["rule"] for span in spans} == {"auth", "keys"}


def test_failed_structural_anchor_handoff_fails_closed_across_redactor_scans() -> None:
    text = '\u200bx-api-key: access_token="a"} secret'
    expected = "\u200bx-api-key: ***"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("keys", "log:api_key_headers"),
            tors.Rule.builtin("oauth", "log:oauth_tokens"),
        ]
    )
    expected_spans = [
        {"start": 12, "end": len(text), "rule": "keys", "label": "keys"}
    ]

    assert redactor.scrub(text) == expected
    assert redactor.scrub(expected) is expected
    assert redactor.scrub_report(text)["text"] == expected
    assert redactor.find_spans(text) == expected_spans
    assert redactor.scrub_folded(text, mode="nfkc_default_ignorable") == expected
    assert redactor.scrub_folded(expected, mode="nfkc_default_ignorable") == expected
    assert (
        redactor.find_spans_folded(text, mode="nfkc_default_ignorable")
        == expected_spans
    )
    assert redactor.contains_folded(text, mode="nfkc_default_ignorable") is True


@pytest.mark.parametrize(
    ("text", "expected", "secret"),
    [
        ("Cookie: a=1 Cookie: sid=secret\u200b", "Cookie: ***", "secret"),
        ("Cookie: a=1 Coo\u200bkie: sid=secret", "Cookie: ***", "secret"),
        ('Cookie: "a=1 Cookie: sid=secret\u200b"', 'Cookie: "***"', "secret"),
        (
            'Authorization: "a=1 x-api-key: secret\u200b"',
            'Authorization: "***"',
            "secret",
        ),
        (
            'x-api-key: "a=1 Coo\u200bkie: sid=secret"',
            'x-api-key: "***"',
            "secret",
        ),
    ],
)
def test_folded_same_line_cookie_and_quoted_containers_preserve_monotonicity(
    text: str, expected: str, secret: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    raw = redactor.scrub(text)
    folded = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert raw == expected
    assert folded == expected
    assert secret not in folded
    assert redactor.scrub_folded(folded, mode="nfkc_default_ignorable") == expected
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable"
    ) == redactor.find_spans(text)
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable", resolve_overlaps=False
    ) == redactor.find_spans(text, resolve_overlaps=False)
    assert redactor.contains_folded(text, mode="nfkc_default_ignorable") is True
    assert redactor.matched_labels_folded(text, mode="nfkc_default_ignorable") == ["all"]


@pytest.mark.parametrize(
    ("text", "expected", "matches_raw_spans"),
    [
        ("Cookie: a=1\nCookie: sid=secret", "Cookie: ***\nCookie: ***", True),
        (
            "Cookie: a=1\nCoo\u200bkie: sid=secret",
            "Cookie: ***\nCoo\u200bkie: ***",
            False,
        ),
    ],
    ids=["canonical-repeated-header", "fold-repaired-header"],
)
def test_folded_deleted_record_separator_preserves_cookie_monotonicity(
    text: str, expected: str, matches_raw_spans: bool
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])

    folded = redactor.scrub_folded(text, mode="ascii_printable")

    assert folded == expected
    assert "secret" not in folded
    assert redactor.scrub_folded(folded, mode="ascii_printable") == expected
    if matches_raw_spans:
        assert redactor.find_spans_folded(
            text, mode="ascii_printable"
        ) == redactor.find_spans(text)


@pytest.mark.parametrize(
    ("text", "expected", "secret"),
    [
        ('x-api-key: Cookie: "sid=tok1"\u200b', "x-api-key: ***", "tok1"),
        ('x-api-key: access_token="tok1"\u200b', "x-api-key: ***", "tok1"),
    ],
)
def test_folded_merged_anchor_spans_validate_every_member_anchor(
    text: str, expected: str, secret: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    raw = redactor.scrub(text)
    folded = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert raw == expected
    assert folded == expected
    assert secret not in folded
    assert redactor.scrub_folded(folded, mode="nfkc_default_ignorable") == expected
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable"
    ) == redactor.find_spans(text)


@pytest.mark.parametrize(
    ("rules", "text", "expected"),
    [
        (
            [
                ("cookie", "log:cookie_headers", 0),
                ("keys", "log:api_key_headers", 0),
            ],
            "Cookie: a=1 x-api-\u200bkey: sk-SECRET123",
            "Cookie: *** x-api-\u200bkey: ***",
        ),
        (
            [("all", "log:all", 0)],
            "Cookie: a=1 x-api-\u200bkey: sk-SECRET123",
            "Cookie: *** x-api-\u200bkey: ***",
        ),
        (
            [
                ("cookie", "log:cookie_headers", 0),
                ("oauth", "log:oauth_tokens", 0),
            ],
            "Cookie: a=1 access_\u200btoken: secret123",
            "Cookie: *** access_\u200btoken: ***",
        ),
        (
            [("all", "log:all", 0)],
            "Cookie: a=1 access_\u200btoken: secret123",
            "Cookie: *** access_\u200btoken: ***",
        ),
        (
            [
                ("cookie", "log:cookie_headers", 0),
                ("keys", "log:api_key_headers", 1),
            ],
            "Cookie: a=1 x-api-\u200bkey: sk-SECRET123",
            "Cookie: *** x-api-\u200bkey: ***",
        ),
        (
            [
                ("cookie", "log:cookie_headers", 0),
                ("keys", "log:api_key_headers", 1),
            ],
            "Cookie: a=1 Coo\u200bkie: sid=secret",
            "Cookie: ***",
        ),
        (
            [("all", "log:all", 0)],
            "Cookie: a=1 Coo\u200bkie: sid=secret1 x-api-\u200bkey: secret2",
            "Cookie: *** x-api-\u200bkey: ***",
        ),
    ],
)
def test_folded_cross_rule_non_auth_anchors_survive_reconciliation(
    rules: list[tuple[str, str, int]], text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin(name, builtin, stage=stage) for name, builtin, stage in rules]
    )
    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")
    assert out == expected
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == expected


def test_folded_short_unrelated_match_does_not_prove_anchor_value_coverage() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("cookie", "log:cookie_headers"),
            tors.Rule.builtin(
                "keys", "log:api_key_headers", allow_exact=["sk-SECRET123"]
            ),
            tors.Rule.literals("prefix", ["sk-"]),
        ]
    )
    text = "Cookie: a=1 x-api-\u200bkey: sk-SECRET123"
    expected = redactor.scrub(text)

    assert expected == "Cookie: ***"
    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "SECRET123" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == expected
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable"
    ) == redactor.find_spans(text)
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable", resolve_overlaps=False
    ) == redactor.find_spans(text, resolve_overlaps=False)
    assert redactor.contains_folded(text, mode="nfkc_default_ignorable") is True
    assert set(
        redactor.matched_labels_folded(text, mode="nfkc_default_ignorable")
    ) == set(redactor.matched_labels(text))


def test_folded_later_anchor_owner_allowlist_does_not_uncover_value() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("cookie", "log:cookie_headers", stage=0),
            tors.Rule.builtin(
                "keys",
                "log:api_key_headers",
                stage=1,
                allow_exact=["sk-SECRET123"],
            ),
        ]
    )
    text = "Cookie: a=1 x-api-\u200bkey: sk-SECRET123"
    expected = redactor.scrub(text)

    assert expected == "Cookie: ***"
    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "sk-SECRET123" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == expected


@pytest.mark.parametrize(
    "text",
    [
        '{"hdr": "Cookie: a=1 x-api-\u200bkey: sk-SECRET123"}',
        '{"hdr": "Cookie: \\"a=1 x-api-\u200bkey: sk-SECRET123\\""}',
        repr('{"hdr": "Cookie: \\\\"a=1 x-api-\u200bkey: sk-SECRET123\\\\""}'),
        '{"hdr": "Authorization: \\"Bearer secr\u200bet123\\""}',
        '{"hdr": "Cookie: \\"sid=secr\u200bet123\\""}',
    ],
)
def test_folded_wrapper_quoted_containers_match_raw_scrub_and_spans(
    text: str,
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    raw = redactor.scrub(text)
    folded = redactor.scrub_folded(text, mode="nfkc_default_ignorable")
    assert folded == raw
    assert redactor.scrub_folded(folded, mode="nfkc_default_ignorable") == raw
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable"
    ) == redactor.find_spans(text)
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable", resolve_overlaps=False
    ) == redactor.find_spans(text)


def test_folded_redacted_anchor_chain_is_a_fixed_point() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    text = (
        "Authorization: Bearer x-api-\u200bkey: secret123\n"
        "Cookie: sid=secret456\n"
        "access_\u200btoken: secret789"
    )
    expected = (
        "Authorization: Bearer x-api-\u200bkey: ***\n"
        "Cookie: ***\n"
        "access_\u200btoken: ***"
    )

    out = redactor.scrub_folded(text, mode="ascii_printable")

    assert out == expected
    assert redactor.scrub_folded(out, mode="ascii_printable") == expected, (
        redactor.find_spans_folded(
            out, mode="ascii_printable", resolve_overlaps=False
        )
    )


def test_folded_handoff_allowlist_exempts_the_original_credential() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("all", "log:all", allow_exact=["tok1"])]
    )
    text = "x-api-\u200bkey: access_token=tok1"

    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == text
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") is out
    assert redactor.find_spans_folded(text, mode="nfkc_default_ignorable") == []
    assert redactor.contains_folded(text, mode="nfkc_default_ignorable") is False
    assert redactor.matched_labels_folded(text, mode="nfkc_default_ignorable") == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "\u200bx-api-key: access_token=tok1, k2",
            "\u200bx-api-key: access_token=tok1, ***",
        ),
        (
            "x-api-\u200bkey: access_token=tok1, k2",
            "x-api-\u200bkey: access_token=tok1, ***",
        ),
    ],
    ids=["leading-fold", "folded-header-name"],
)
def test_folded_failed_handoff_prefix_exemption_still_masks_list_tail(
    text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "all", "log:all", allow_prefixes=["access_token=tok1"]
            )
        ]
    )
    canonical = "x-api-key: access_token=tok1, k2"
    assert redactor.scrub(canonical) == "x-api-key: access_token=tok1, ***"

    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected, redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable", resolve_overlaps=False
    )
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == expected
    assert "k2" not in out
    unresolved = redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable", resolve_overlaps=False
    )
    assert [
        (text[span["start"] : span["end"]], span["label"]) for span in unresolved
    ] == [("k2", "all")]
    assert redactor.contains_folded(text, mode="nfkc_default_ignorable") is True
    assert redactor.matched_labels_folded(text, mode="nfkc_default_ignorable") == ["all"]


@pytest.mark.parametrize(
    "spec", ["log:bare_bearer", "log:bare_bearer_strict"], ids=["basic", "strict"]
)
def test_composed_bare_bearer_and_secret_builtins_redact_padded_token_before_pem(
    spec: str,
) -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("bearer", spec),
            tors.Rule.builtin("secret", "log:secret_tokens"),
        ]
    )
    text = f"Bearer abcdef123456==/{_PRIVATE_KEY_BLOCK}\nok\u200b"
    expected = "Bearer ***/***\nok\u200b"

    assert redactor.scrub(text) == expected
    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "abcdef123456==" not in out
    assert "BODY" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == expected
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable"
    ) == redactor.find_spans(text)


@pytest.mark.parametrize(
    "spec", ["log:bare_bearer", "log:bare_bearer_strict"], ids=["basic", "strict"]
)
@pytest.mark.parametrize(
    ("separator", "mode"),
    [("\n", "ascii_printable"), ("\ufb00", "nfkc_default_ignorable")],
    ids=["deleted-newline", "nfkc-expansion"],
)
def test_folded_bare_bearer_preserves_a_mid_value_pem_header(
    spec: str, separator: str, mode: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("bearer", spec)])
    text = f"Bearer abcdef123456{separator}{_PRIVATE_KEY_BLOCK}"
    expected = f"Bearer ***{separator}{_PRIVATE_KEY_BLOCK}"

    out = redactor.scrub_folded(text, mode=mode)

    assert out == expected
    assert redactor.scrub_folded(out, mode=mode) == expected


def test_folded_auth_preserves_a_pem_header_after_a_deleted_line_break() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", "log:auth_headers")])
    text = f"Authorization: Bearer abcdef123456\n{_PRIVATE_KEY_BLOCK}"
    expected = f"Authorization: Bearer ***\n{_PRIVATE_KEY_BLOCK}"

    out = redactor.scrub_folded(text, mode="ascii_printable")

    assert out == expected
    assert redactor.scrub_folded(out, mode="ascii_printable") == expected


def test_log_all_single_pass_diverges_from_ordered_chain() -> None:
    # Documented contract (`docs/api.md`, "Rounds" under `tors.CompiledRedactor`):
    # `CompiledRedactor` scans the original text independently per builtin and
    # splices adjacent spans in one pass, whereas `scrub_log_text` applies
    # canonical ordered passes over each pass's output.
    log_redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    divergent = r"https://u:p@h\nDETAIL:secret"
    redactor_out = log_redactor.scrub(divergent)
    chain_out = tors.scrub_log_text(divergent, "all")
    assert redactor_out == "https://******"
    assert chain_out == "https://***"
    assert log_redactor.scrub(redactor_out) == redactor_out
    assert tors.scrub_log_text(chain_out, "all") == chain_out


def test_compiled_redactor_single_pass_masks_nested_anchor_tail() -> None:
    nested_anchor = (
        "Authorization: Bearer Authorization: a Authorization: Bearer abc SECRETMARK99"
    )
    for builtin in ("log:auth_headers_strict", "log:all"):
        redactor = tors.CompiledRedactor([tors.Rule.builtin("r", builtin)])
        got = redactor.scrub(nested_anchor)
        assert "SECRETMARK99" not in got
        assert got == "Authorization: Bearer Authorization: ***"
        assert redactor.scrub(got) == got


@pytest.mark.parametrize(
    ("text", "builtin", "expected"),
    [
        ('access_token=""SECRETMARK99', "log:all", "access_token=***"),
        ('access_token="abc"SECRETMARK99', "log:all", "access_token=***"),
        ('password=""SECRETMARK99', "log:default", "password=***"),
        ('password="abc"SECRETMARK99', "log:default", "password=***"),
        ("password=''SECRETMARK99", "log:default", "password=***"),
        ('?password=""SECRETMARK99&next=1', "log:default", "?password=***&next=1"),
    ],
)
def test_compiled_redactor_single_pass_masks_glued_conninfo_quote_suffix(
    text: str, builtin: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("r", builtin)])
    got = redactor.scrub(text)
    assert "SECRETMARK99" not in got
    assert got == expected
    assert redactor.scrub(got) == got


def test_a_staged_userinfo_then_contact_email_pipeline_redacts_a_log_fields_email() -> None:
    # The reason the userinfo grammar stops at a log delimiter: stage 0's
    # `log:uri_userinfo_full` leaves a field's address intact, so stage 1's
    # `pii:contact_email` can redact it whole instead of receiving only a
    # domain after a swallowed userinfo span.
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("userinfo_full", "log:uri_userinfo_full", stage=0),
            tors.Rule.builtin(
                "email", "pii:contact_email", stage=1, replace="[REDACTED]"
            ),
        ]
    )
    email_marker = tors.scrub_pii("ada@example.test")
    assert email_marker.startswith("@example.test~")
    assert "ada" not in email_marker
    for text, expected in (
        (
            "url=https://example.test&email=ada@example.test",
            "url=https://example.test&email=[REDACTED]",
        ),
        (
            "url=https://example.test;email=ada@example.test",
            "url=https://example.test;email=[REDACTED]",
        ),
        (
            "url=https://example.test&ts=10:00:00&email=ada@example.test",
            "url=https://example.test&ts=10:00:00&email=[REDACTED]",
        ),
        (
            "url=https://example.test:8080&email=ada@example.test",
            "url=https://example.test:8080&email=[REDACTED]",
        ),
        (
            "url=https://example.test:8080;email=ada@example.test",
            "url=https://example.test:8080;email=[REDACTED]",
        ),
        (
            "url=https://example.test:8080,email=ada@example.test",
            "url=https://example.test:8080,email=[REDACTED]",
        ),
        (
            "url=https://127.0.0.1:8080&email=ada@example.test",
            "url=https://127.0.0.1:8080&email=[REDACTED]",
        ),
        (
            "url=https://localhost:8080&email=ada@example.test",
            "url=https://localhost:8080&email=[REDACTED]",
        ),
        (
            "url=https://example.test:8080&ts=10:00:00&email=ada@example.test",
            "url=https://example.test:8080&ts=10:00:00&email=[REDACTED]",
        ),
        (
            '{"url":"https://example.test:8080","email":"ada@example.test"}',
            '{"url":"https://example.test:8080","email":"[REDACTED]"}',
        ),
        (
            "{'url':'https://example.test','email':'ada@example.test'}",
            "{'url':'https://example.test','email':'[REDACTED]'}",
        ),
    ):
        assert redactor.scrub(text) == expected, text
        # The sequential public calls agree: the log scrub leaves the origin and
        # email intact, and the contact-email pass redacts the address while
        # preserving the URL origin verbatim.
        assert tors.scrub_log_text(text) is text
        sequential = tors.scrub_pii(tors.scrub_log_text(text))
        assert "ada@example.test" not in sequential
        assert sequential == expected.replace("[REDACTED]", email_marker)

    # Firing stage-0 hand-off: stage 0 (`log:uri_userinfo_full`) masks the
    # passwordless authority token while stopping at `&`, so stage 1
    # (`pii:contact_email`) still redacts the trailing email field.
    firing = "url=https://token@host&email=ada@example.test"
    assert redactor.scrub(firing) == "url=https://***@host&email=[REDACTED]"
    log_scrubbed = tors.scrub_log_text(firing, rules=["uri_userinfo_full"])
    assert log_scrubbed == "url=https://***@host&email=ada@example.test"
    sequential_firing = tors.scrub_pii(log_scrubbed)
    assert "ada@example.test" not in sequential_firing
    assert sequential_firing == f"url=https://***@host&email={email_marker}"

    # A ported passwordless token: the boundary records the `@` before the
    # port, so stage 0 masks the token instead of leaking it and stage 1 still
    # receives the whole trailing address.
    ported = "url=https://token@host:8080&email=ada@example.test"
    ported_expected = "url=https://***@host:8080&email=[REDACTED]"
    assert redactor.scrub(ported) == ported_expected
    ported_log = tors.scrub_log_text(ported, rules=["uri_userinfo_full"])
    assert ported_log == "url=https://***@host:8080&email=ada@example.test"
    sequential_ported = tors.scrub_pii(ported_log)
    assert "ada@example.test" not in sequential_ported
    assert sequential_ported == f"url=https://***@host:8080&email={email_marker}"
    # The token itself never survives either stage.
    assert "token" not in redactor.scrub(ported)


def test_builtin_cookie_headers_redacts_cookie_values_and_preserves_prose() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "builtin", "name": "cookie", "builtin": "log:cookie_headers"}]
    )

    assert redactor.scrub("Cookie: sid=abc; theme=dark") == "Cookie: ***"
    assert (
        redactor.scrub(
            'Set-Cookie: sid="abc"; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly'
        )
        == "Set-Cookie: ***"
    )
    assert redactor.scrub('{"Cookie": "sid=abc; b=2"}') == '{"Cookie": "***"}'
    assert (
        redactor.scrub("curl -H 'Cookie: sid=\"abc\"; b=2' https://example.com")
        == "curl -H 'Cookie: ***' https://example.com"
    )
    for text in [
        "cookie: chocolate chip",
        "No cookie: retrying",
        '{"cookie": "enabled"}',
        "Cookie: ***",
    ]:
        assert redactor.scrub(text) is text, text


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
            '{"msg": "hdr Cookie: theme=\'dark\', session=SECRET", "user": "ada"}',
            '{"msg": "hdr Cookie: ***", "user": "ada"}',
        ),
        (
            r'''{'payload': '{"msg": "hdr Cookie: theme=\\"dark\\", session=SECRET''',
            r'''{'payload': '{"msg": "hdr Cookie: ***''',
        ),
        (
            r'["hdr Cookie: sid=foo\\", "safe"]',
            r'["hdr Cookie: ***", "safe"]',
        ),
        ("Cookie: sid=abc')secret", "Cookie: ***"),
        ('log(Cookie: theme="dark")', "log(Cookie: ***)"),
        (
            "Cookie: theme='a\", \"session=SECRETVALUE\"",
            "Cookie: ***",
        ),
    ],
)
def test_builtin_cookie_headers_masks_comma_joined_quoted_values(
    text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "builtin", "name": "cookie", "builtin": "log:cookie_headers"}]
    )

    masked = redactor.scrub(text)

    assert masked == expected
    assert "SECRET" not in masked
    assert "opaque_cookie_val" not in masked
    assert redactor.scrub(masked) == masked
    assert redactor.find_spans(masked) == []
    assert redactor.scrub_report(text)["text"] == expected


def test_log_all_cookie_handoff_masks_quoted_comma_cookie_value() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "builtin", "name": "all", "builtin": "log:all"}]
    )
    text = 'x-api-key: Cookie: theme="dark", session=SECRETVALUE'

    masked = redactor.scrub(text)

    assert masked == "x-api-key: Cookie: ***"
    assert "SECRET" not in masked
    assert redactor.scrub(masked) == masked
    assert redactor.find_spans(masked) == []


def test_builtin_cookie_headers_preserves_json_and_repr_siblings_after_masking() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "builtin", "name": "cookie", "builtin": "log:cookie_headers"}]
    )

    json_text = '{"msg": "hdr Cookie: theme=\'dark\', session=SECRET", "user": "ada"}'
    masked_json = redactor.scrub(json_text)
    assert masked_json == '{"msg": "hdr Cookie: ***", "user": "ada"}'
    assert "SECRET" not in masked_json
    assert json.loads(masked_json) == {"msg": "hdr Cookie: ***", "user": "ada"}

    repr_text = "{'msg': 'hdr Cookie: theme=\"dark\", session=SECRET', 'user': 'ada'}"
    masked_repr = redactor.scrub(repr_text)
    assert masked_repr == "{'msg': 'hdr Cookie: ***', 'user': 'ada'}"
    assert "SECRET" not in masked_repr
    assert ast.literal_eval(masked_repr) == {"msg": "hdr Cookie: ***", "user": "ada"}


# --- the literals rule -----------------------------------------------------


def test_literals_rule_matches_a_runtime_set_of_strings() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.literals("known", ["alpha-secret", "beta-secret"])]
    )
    text = "x alpha-secret y beta-secret z"
    assert redactor.scrub(text) == "x *** y *** z"
    spans = [
        {"start": 2, "end": 14, "rule": "known", "label": "known"},
        {"start": 17, "end": 28, "rule": "known", "label": "known"},
    ]
    assert redactor.find_spans(text) == spans
    assert redactor.scrub_report(text) == {
        "text": "x *** y *** z",
        "counts": {"known": 2},
        "spans": spans,
    }
    assert redactor.contains(text) is True
    assert redactor.contains("nothing here") is False
    # A literal set is one rule, not one rule per spelling, so a set well past
    # MAX_RULES still compiles and shares one automaton.
    wide = tors.CompiledRedactor(
        [tors.Rule.literals("known", [f"customer-{index}" for index in range(400)])]
    )
    assert wide.scrub("customer-399 customer-0") == "*** ***"


def test_literals_present_each_start_longest_first() -> None:
    """A literal nested inside a longer one is suppressed, not reported beside
    it: each start is drained longest first, so the contained spelling never
    becomes its own span."""
    redactor = tors.CompiledRedactor([tors.Rule.literals("known", ["foo", "foo_bar"])])
    assert redactor.find_spans("foo_bar", resolve_overlaps=False) == [
        {"start": 0, "end": 7, "rule": "known", "label": "known"}
    ]
    assert redactor.scrub("foo_bar foo") == "*** ***"


def test_a_rejected_longer_literal_does_not_hide_a_shorter_one() -> None:
    allowed = tors.CompiledRedactor(
        [tors.Rule.literals("known", ["foo", "foo_bar"], allow_exact=["foo_bar"])]
    )
    assert allowed.scrub("foo_bar") == "***_bar"
    assert allowed.contains("foo_bar") is True
    suffix_allowed = tors.CompiledRedactor(
        [tors.Rule.literals("known", ["foo_bar", "bar"], allow_exact=["foo_bar"])]
    )
    assert suffix_allowed.scrub("foo_bar") == "foo_***"
    assert suffix_allowed.contains("foo_bar") is True
    validated = tors.CompiledRedactor(
        [tors.Rule.literals("known", ["AB12", "ABCD"], validator="has_digit")]
    )
    assert validated.scrub("ABCD AB12") == "ABCD ***"
    assert validated.contains("ABCD AB12") is True
    assert validated.contains("ABCD") is False


def test_literals_allow_prefixes_fold_independently_of_matching() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.literals(
                "known",
                ["PublicSecret", "other"],
                case_insensitive=True,
                allow_prefixes=["public"],
                allow_case_insensitive=True,
            )
        ]
    )
    assert redactor.scrub("publicsecret other") == "publicsecret ***"
    assert redactor.contains("publicsecret") is False


def test_literals_partial_overlaps_union_into_one_fail_closed_span() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.literals("known", ["foo_bar", "bar_baz"])]
    )
    assert redactor.scrub("foo_bar_baz") == "***"
    assert redactor.find_spans("foo_bar_baz") == [
        {"start": 0, "end": 11, "rule": "known", "label": "known"}
    ]


@given(
    literals=st.lists(
        st.sampled_from(["a", "aa", "aaa", "ab", "aba", "ba", "bab", "b", "_"]),
        min_size=1,
        max_size=5,
        unique=True,
    ),
    text=st.text(alphabet=st.sampled_from(["a", "b", "_"]), max_size=12),
)
@settings(max_examples=200, deadline=None)
def test_literals_match_a_naive_overlapping_reference(
    literals: list[str], text: str
) -> None:
    candidates: list[tuple[int, int]] = []
    for literal in literals:
        start = text.find(literal)
        while start >= 0:
            candidates.append((start, start + len(literal)))
            start = text.find(literal, start + 1)

    survivors: list[tuple[int, int]] = []
    covered = 0
    for start, end in sorted(candidates, key=lambda span: (span[0], -span[1])):
        if end > covered:
            survivors.append((start, end))
            covered = end

    resolved: list[tuple[int, int]] = []
    for start, end in survivors:
        if resolved and start < resolved[-1][1]:
            resolved[-1] = (resolved[-1][0], max(resolved[-1][1], end))
        else:
            resolved.append((start, end))
    expected = text
    for start, end in reversed(resolved):
        expected = expected[:start] + "***" + expected[end:]

    redactor = tors.CompiledRedactor([tors.Rule.literals("known", literals)])
    assert redactor.find_spans(text, resolve_overlaps=False) == [
        {"start": start, "end": end, "rule": "known", "label": "known"}
        for start, end in survivors
    ]
    assert redactor.scrub(text) == expected
    assert redactor.contains(text) is bool(survivors)


def test_literals_boundaries_and_ascii_case_folding() -> None:
    token = tors.CompiledRedactor(
        [
            tors.Rule.literals(
                "known", ["secret"], left_boundary="token", right_boundary="token"
            )
        ]
    )
    assert token.scrub("secret secretive xsecret secret-suffix") == (
        "*** secretive xsecret secret-suffix"
    )
    excluded = tors.CompiledRedactor(
        [
            tors.Rule.literals(
                "known", ["42"], left_boundary={"exclude": {"chars": "0123456789x"}}
            )
        ]
    )
    assert excluded.scrub("142 42 x42") == "142 *** x42"
    nested_boundary = tors.CompiledRedactor(
        [tors.Rule.literals("known", ["foo", "foo-bar"], right_boundary="word")]
    )
    assert nested_boundary.scrub("foo-barx") == "***-barx"
    folded = tors.CompiledRedactor(
        [tors.Rule.literals("known", ["TeSt", "vÉ"], case_insensitive=True)]
    )
    assert folded.scrub("test TEST vé VÉ") == "*** *** vé ***"


def test_literals_rule_honours_label_replacement_and_staging() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.literals(
                "known",
                ["alpha-secret"],
                label="known secret",
                replace=tors.Replace.literal("[known]"),
            )
        ]
    )
    assert redactor.scrub("alpha-secret") == "[known]"
    assert redactor.scrub_report("alpha-secret") == {
        "text": "[known]",
        "counts": {"known": 1},
        "spans": [{"start": 0, "end": 12, "rule": "known", "label": "known secret"}],
    }
    # A staged literal rule scans the previous stage's output like any rule.
    staged = tors.CompiledRedactor(
        [
            tors.Rule.kv("kv", ["password"], replace="<token>"),
            tors.Rule.literals("known", ["<token>"], replace="[known]", stage=1),
        ]
    )
    assert staged.scrub("password=x") == "password=[known]"


def test_literals_are_detected_through_an_evasion_fold() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.literals("known", ["alphasecret"])])
    text = "alpha\u200bsecret"
    assert redactor.scrub(text) == text
    assert redactor.scrub_folded(text, mode="ascii_printable") == "***"
    assert redactor.contains_folded(text, mode="ascii_printable") is True
    assert redactor.find_spans_folded(text, mode="ascii_printable") == [
        {"start": 0, "end": 12, "rule": "known", "label": "known"}
    ]


# --- url rules -------------------------------------------------------------


def test_url_rule_redacts_each_whole_token_across_every_scan_path() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.url("link")])
    text = "GET https://example.com/a?b=1#c then http://other.test/x"
    spans = [
        {"start": 4, "end": 31, "rule": "link", "label": "link"},
        {"start": 37, "end": 56, "rule": "link", "label": "link"},
    ]
    assert redactor.scrub(text) == "GET *** then ***"
    assert redactor.find_spans(text) == spans
    assert redactor.find_spans(text, resolve_overlaps=False) == spans
    report = redactor.scrub_report(text)
    assert report["text"] == redactor.scrub(text)
    assert report["counts"] == {"link": 2}
    assert report["spans"] == spans
    assert redactor.contains(text) is True
    assert redactor.matched_labels(text) == ["link"]
    assert redactor.contains("nothing to see") is False
    # The folded lanes run the same scanner and splice the original text.
    assert redactor.scrub_folded(text, mode="ascii_printable") == "GET *** then ***"
    assert redactor.find_spans_folded(text, mode="ascii_printable") == spans
    assert redactor.matched_labels_folded(text, mode="ascii_printable") == ["link"]


def test_url_rule_matches_only_its_configured_schemes() -> None:
    default = tors.CompiledRedactor([tors.Rule.url("link")])
    text = "http://a.test/x ftp://b.test/y https://c.test/z"
    assert default.scrub(text) == "*** ftp://b.test/y ***"
    ftp_only = tors.CompiledRedactor([{"kind": "url", "name": "link", "schemes": ["FTP"]}])
    assert ftp_only.scrub(text) == "http://a.test/x *** https://c.test/z"
    # An unsupported scheme in front of a supported one does not hide it.
    assert default.scrub("custom://open?u=https://secret.test/x") == "custom://open?u=***"
    assert default.scrub("see https://secret.test/x now") == "see *** now"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("https://example.com#access_token=xyz", "***"),
        ('{"url":"https://evil.com/exfil?token=secret%ZZ"}', '{"url":"***"}'),
        (r'"https://evil.com/a\nnext"', r'"***\nnext"'),
        ("see https://en.wikipedia.org/wiki/Rust_(programming_language).", "see ***."),
        ("https://example.com/café rest", "***é rest"),
    ],
    ids=["fragment", "raw-percent", "json-escape", "balanced-path", "non-ascii-end"],
)
def test_url_rule_redacts_secret_bearing_components_without_eating_framing(
    text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.url("link")])

    assert redactor.scrub(text) == expected


def test_url_file_scheme_requires_a_nonempty_component_and_never_uses_host_exemptions() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.url("file", schemes=("file",), allow_hosts=("localhost",))]
    )

    for matched in (
        "file:///etc/passwd",
        "file://?x=1",
        "file:///?x=1",
        "file:///#fragment",
    ):
        assert redactor.scrub(matched) == "***", matched
        assert redactor.contains(matched) is True, matched
    for text in ("file://", "file:///", "file:////", "file://?", "file:///?", "file://#"):
        assert redactor.scrub(text) is text, text


def test_url_rule_fails_closed_on_rejected_authorities_with_components() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.url("link", allow_hosts=["example.com", "::1"])]
    )

    for token in (
        "https://a..b/?token=SECRET123",
        "https://.example.com/?token=SECRET123",
        "https://[:::]/?token=SECRET123",
        "https:///?token=SECRET123",
        "https://?token=SECRET123",
    ):
        assert redactor.scrub(token) == "***", token
        assert redactor.contains(token) is True, token

    for prose in (
        "https://",
        "https://, next",
        "https://.",
        "https://)",
        "https://.invalid",
        "https://[:::]",
        "https:///",
        "https://?",
    ):
        assert redactor.scrub(prose) is prose, prose
        assert redactor.contains(prose) is False, prose

    for iri in (
        "https://ü.example/x?token=SECRET123",
        "https://shop.ü.example/x?token=SECRET123",
        "https://例え.jp/reset?token=SECRET123",
    ):
        assert redactor.scrub_folded(iri, mode="ascii_printable") == "***", iri
        assert redactor.contains_folded(iri, mode="ascii_printable") is True, iri

    bare_idn = "https://例え.jp"
    assert redactor.scrub_folded(bare_idn, mode="ascii_printable") == bare_idn
    assert redactor.contains_folded(bare_idn, mode="ascii_printable") is False


def test_url_rule_enforces_scheme_and_host_list_limits_at_compile_time() -> None:
    schemes = [f"s{index}" for index in range(32)]
    hosts = [f"h{index}.test" for index in range(128)]
    redactor = tors.CompiledRedactor(
        [{"kind": "url", "name": "link", "schemes": schemes, "allow_hosts": hosts}]
    )
    assert redactor.scrub("s0://secret.test s31://secret.test") == "*** ***"

    for field, values in (("schemes", [*schemes, "s32"]), ("allow_hosts", [*hosts, "h128.test"])):
        with pytest.raises(ValueError, match="maximum") as refused:
            tors.CompiledRedactor([{"kind": "url", "name": "link", field: values}])
        assert getattr(refused.value, "kind", None) == "refused"


def test_url_allow_hosts_exempts_only_the_named_hosts() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "url",
                "name": "link",
                "schemes": ["https"],
                "allow_hosts": ["docs.example.com", "*.internal.test", "[2001:db8::1]"],
            }
        ]
    )
    for kept in [
        "see https://docs.example.com/a?b=1 now",
        "see https://docs.example.com/a%ZZ?q=%#% now",
        "see https://DOCS.Example.com./ now",
        "see https://a.internal.test/x now",
        "see https://a.b.internal.test/x now",
        "see https://[2001:db8::1]:8443/x now",
    ]:
        assert redactor.scrub(kept) == kept, kept
        assert redactor.contains(kept) is False, kept
    for redacted in [
        # The wildcard never matches the bare domain, and it can only match a
        # whole label, so neither a suffix nor a prefix spoof is exempt.
        "see https://internal.test/x now",
        "see https://docs.example.com.evil.com/x now",
        "see https://evil-docs.example.com/x now",
        "see https://docs.example.com@evil.test/x now",
        # An allowlisted host never exempts the credentials beside it.
        "see https://admin:hunter2@docs.example.com/ now",
    ]:
        assert redactor.scrub(redacted) == "see *** now", redacted
    # A percent-encoded host cannot borrow the allowlisted prefix and redacts whole.
    assert redactor.scrub("see https://docs.example.com%2eevil.test/x now") == "see *** now"


def test_url_allow_hosts_refuses_noncanonical_trailing_dots_at_token_end() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.url("link", allow_hosts=["docs.example.com"])]
    )

    # Prose trimming may shorten the candidate, but exemption reparses the
    # original host. Repeated trailing dots are not a canonical FQDN dot.
    for text, expected in [
        ("https://docs.example.com..", "***.."),
        ("https://docs.example.com..?", "***..?"),
    ]:
        assert redactor.scrub(text) == expected, text
        assert redactor.contains(text) is True, text


def test_url_allow_hosts_does_not_exempt_a_prefix_of_a_non_ascii_authority() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.url("link", allow_hosts=["docs.example.com"])]
    )
    text = "https://docs.example.com\u200b.evil.test/secret"

    # The ASCII-only scanner stops at the invisible scalar, but that scalar is
    # inside the original authority rather than prose after an exempt URL.
    assert redactor.scrub(text) == "***\u200b.evil.test/secret"
    assert redactor.contains(text) is True


def test_url_allow_hosts_does_not_exempt_a_prefix_of_a_noncanonical_authority() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.url("link", allow_hosts=["docs.example.com"])]
    )
    for noncanonical in (
        "https://docs.example.com!evil.test/secret",
        "https://docs.example.com!/secret",
        "https://docs.example.com!:8080/secret",
        "https://docs.example.com:/path?token=SECRET123",
        "https://docs.example.com:80%2fevil.test/x",
        "https://docs.example.com:8080%2f/path?token=SECRET123",
        "https://docs.example.com:8080O?token=SECRET123",
        "https://docs.example.com|x?token=SECRET123",
        "https://a%61.com|x?token=SECRET123",
    ):
        assert redactor.scrub(noncanonical) == "***", noncanonical
        assert redactor.contains(noncanonical) is True, noncanonical

    for honest in (
        "https://docs.example.com, then",
        "(https://docs.example.com)",
        "https://docs.example.com!",
        "https://docs.example.com!!",
        "(https://docs.example.com!)",
        "https://docs.example.com:8080,",
        "https://docs.example.com:8080.",
        "https://docs.example.com:8080!",
        "(https://docs.example.com:8080!)",
    ):
        assert redactor.scrub(honest) == honest, honest
        assert redactor.contains(honest) is False, honest


def test_url_allow_hosts_is_judged_on_the_original_lane_in_a_folded_scan() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "url", "name": "link", "allow_hosts": ["docs.example.com"]}]
    )
    # The fold joins the invisible scalar into the allowlisted host, but the
    # exemption is decided on the original text, where the host is a different
    # name, so the URL is redacted rather than exempted.
    spoof = "https://docs.exa\u200bmple.com/secret"
    assert redactor.scrub_folded(spoof, mode="ascii_printable") == "***"
    assert redactor.contains_folded(spoof, mode="ascii_printable") is True
    assert redactor.matched_labels_folded(spoof, mode="ascii_printable") == ["link"]
    honest = "https://docs.example.com/secret"
    assert redactor.scrub_folded(honest, mode="ascii_printable") == honest


def test_url_rule_is_total_over_a_lone_surrogate() -> None:
    # A lone surrogate is neutralized 1:1 at the argument boundary, so every
    # scan stays total and the span is reported in argument character
    # indices. The neutralized scalar is non-ASCII, so the URL stops there.
    redactor = tors.CompiledRedactor([tors.Rule.url("link")])
    text = "see https://a.test/x\ud800 y"
    assert redactor.scrub(text) == "see ***\ufffd y"
    assert redactor.find_spans(text) == [
        {"start": 4, "end": 20, "rule": "link", "label": "link"}
    ]
    assert redactor.contains(text) is True
    # The folded lanes read the same text: the non-printable scalar carries
    # into the folded span rather than failing the scan.
    assert redactor.contains_folded(text, mode="ascii_printable") is True
    assert redactor.matched_labels_folded(text, mode="ascii_printable") == ["link"]


def test_url_rule_converges_across_rounds() -> None:
    # Stage 1 spells a URL and stage 0 redacts URLs, so the pair reaches an
    # empty text only on a second round.
    def specs() -> list[dict[str, object]]:
        origin = tors.Rule.literals(
            "origin", ["PLACEHOLDER"], stage=1, replace="http://b.test"
        )
        return [tors.Rule.url("link", replace=tors.Replace.drop()), origin]

    assert tors.CompiledRedactor(specs()).scrub("PLACEHOLDER") == "http://b.test"
    assert tors.CompiledRedactor(specs(), max_rounds=2).scrub("PLACEHOLDER") == ""


@pytest.mark.parametrize(
    "spec",
    [
        # Neither list field reads `None` as "omitted": one field has a
        # documented default and the other decides what stays in the clear.
        {"kind": "url", "name": "u", "schemes": None},
        {"kind": "url", "name": "u", "allow_hosts": None},
        {"kind": "url", "name": "u", "schemes": []},
        {"kind": "url", "name": "u", "schemes": ["not a scheme"]},
        {"kind": "url", "name": "u", "schemes": ["a" * 65]},
        {"kind": "url", "name": "u", "allow_hosts": ["https://docs.example.com"]},
        {"kind": "url", "name": "u", "allow_hosts": ["*example.com"]},
        {"kind": "url", "name": "u", "allow_hosts": ["docs.example.com:8080"]},
        # A whole URL has no capture and no meaningful generic validator.
        {"kind": "url", "name": "u", "validator": "ipv4"},
        {"kind": "url", "name": "u", "replace": tors.Replace.mask_capture()},
        {"kind": "url", "name": "u", "capture": True},
        {"kind": "url", "name": "u", "allow_host": ["docs.example.com"]},
    ],
    ids=[
        "schemes-none",
        "allow-hosts-none",
        "schemes-empty",
        "scheme-spelling",
        "scheme-too-long",
        "host-is-a-url",
        "host-mid-wildcard",
        "host-with-port",
        "validator",
        "mask-capture",
        "capture-field",
        "unknown-field",
    ],
)
def test_url_rule_refuses_malformed_fields(spec: dict[str, object]) -> None:
    with pytest.raises(ValueError) as refused:
        tors.CompiledRedactor([spec])
    assert getattr(refused.value, "kind", None) == "refused"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schemes", "https"),
        ("schemes", b"https"),
        ("schemes", [1]),
        ("allow_hosts", "docs.example.com"),
        ("allow_hosts", b"docs.example.com"),
        ("allow_hosts", [1]),
    ],
    ids=[
        "schemes-bare-str",
        "schemes-bare-bytes",
        "schemes-not-a-str-item",
        "hosts-bare-str",
        "hosts-bare-bytes",
        "hosts-not-a-str-item",
    ],
)
def test_url_rule_refuses_a_list_that_is_not_strs(field: str, value: object) -> None:
    # `str` and `bytes` are sequences, so a bare one would otherwise be read
    # item by item; the shared bounded walk refuses both, exactly as it does
    # for every other rule's list field.
    with pytest.raises(TypeError):
        tors.CompiledRedactor([{"kind": "url", "name": "u", field: value}])


def test_an_unknown_rule_kind_names_every_accepted_kind() -> None:
    with pytest.raises(ValueError, match="kind must be one of") as refused:
        tors.CompiledRedactor([{"kind": "host", "name": "u"}])
    message = str(refused.value)
    for kind in ("builtin", "prefix", "segment", "context", "kv", "literals", "url"):
        assert repr(kind) in message, message


def test_rule_url_builder_and_direct_mapping_are_interchangeable() -> None:
    built = tors.Rule.url(
        "link", schemes=("https",), allow_hosts=("docs.example.com",), stage=1
    )
    direct = {
        "kind": "url",
        "name": "link",
        "schemes": ["https"],
        "allow_hosts": ["docs.example.com"],
        "stage": 1,
    }
    text = "see https://docs.example.com/a and https://secret.test/b now"
    assert tors.CompiledRedactor([built]).scrub(text) == (
        tors.CompiledRedactor([direct]).scrub(text)
    )
    assert tors.CompiledRedactor([built]).find_spans(text) == (
        tors.CompiledRedactor([direct]).find_spans(text)
    )
    # The builder hands an explicit `None` to the engine from either spelling,
    # so the refusal and its message are the same ValueError.
    for rules in (
        [tors.Rule.url("link", schemes=None)],
        [{"kind": "url", "name": "link", "schemes": None}],
    ):
        with pytest.raises(ValueError, match="schemes") as refused:
            tors.CompiledRedactor(rules)
        assert getattr(refused.value, "kind", None) == "refused"


# --- the builders ----------------------------------------------------------


@given(
    st.lists(
        st.one_of(
            st.just("DETAIL:"),
            st.just("DETAIL"),
            st.just("\\n"),
            st.just("\\r"),
            st.just("\n"),
            st.just("\r\n"),
            st.sampled_from([" ", "|", "+", "'", '"', ")", "]", "x", "secret"]),
        ),
        max_size=16,
    ).map("".join)
)
@settings(max_examples=500, deadline=None, derandomize=True)
def test_builtin_pg_detail_lines_matches_the_sequential_builtin_chain(text: str) -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "builtin",
                "name": "detail",
                "builtin": "log:pg_detail_lines",
                "replace": tors.Replace.drop(),
            }
        ]
    )

    assert redactor.scrub(text) == tors.scrub_log_text(text, rules=["pg_detail_lines"])


def test_direct_builder_closed_value_annotations_match_the_public_contract() -> None:
    assert get_type_hints(tors.Rule.context)["redact_target"] == Literal["value", "full"]
    assert get_type_hints(tors.Rule.kv)["key_match"] == tors.RedactorMatchMode
    assert get_type_hints(tors.Rule.kv)["anchors"] == Sequence[tors.RedactorAnchor]
    assert get_type_hints(tors.Rule.kv)["quote_modes"] == Sequence[tors.RedactorQuoteMode]
    assert get_type_hints(tors.Rule.kv)["case_fold"] == tors.KeyCaseFold
    assert get_type_hints(tors.Rule.kv)["validator"] == tors.RedactorValidator | None
    assert get_type_hints(tors.Rule.prefix)["tail_charset"] == (
        tors.RedactorCharsetName | dict[str, Any]
    )
    assert get_type_hints(tors.Rule.prefix)["left_boundary"] == (
        tors.RedactorBoundaryName | dict[str, Any]
    )
    assert get_type_hints(tors.Seg.run)["charset"] == tors.RedactorCharsetName | dict[str, Any]
    parameters = inspect.signature(tors.Rule.kv).parameters
    assert parameters["key_match"].default == "exact"
    assert parameters["anchors"].default == ("query", "conninfo")
    assert parameters["quote_modes"].default == ("single", "double", "unquoted")
    assert parameters["case_fold"].default == "ascii"
    assert parameters["split_camel_case"].default is False
    assert parameters["separator_equivalence"].default is False
    assert inspect.signature(tors.Rule.builtin).parameters[
        "allow_case_insensitive"
    ].default is False


def test_builders_produce_the_direct_mapping_schema() -> None:
    assert tors.Rule.prefix("sk", ["sk-"], min_tail=4) == {
        "kind": "prefix",
        "name": "sk",
        "prefixes": ["sk-"],
        "min_tail": 4,
        "max_tail": None,
        "maximal": True,
        "tail_charset": "token",
        "case_insensitive": False,
        "left_boundary": "token",
        "right_boundary": "none",
        "escape_carveouts": False,
        "validator": None,
        "allow_prefixes": [],
        "allow_exact": [],
        "allow_case_insensitive": False,
        "label": None,
        "priority": 0,
        "stage": 0,
        "replace": None,
    }
    assert tors.Rule.builtin("b", "log:jwt_tokens") == {
        "kind": "builtin",
        "name": "b",
        "builtin": "log:jwt_tokens",
        "allow_prefixes": [],
        "allow_exact": [],
        "allow_case_insensitive": False,
        "label": None,
        "priority": 0,
        "stage": 0,
        "replace": None,
    }
    assert tors.Rule.kv("k", ["password"])["case_fold"] == "ascii"
    assert tors.Rule.kv("k", ["password"])["split_camel_case"] is False
    assert tors.Rule.kv("k", ["password"])["separator_equivalence"] is False
    assert tors.Rule.literals("l", ["alpha-secret"]) == {
        "kind": "literals",
        "name": "l",
        "literals": ["alpha-secret"],
        "case_insensitive": False,
        "left_boundary": "none",
        "right_boundary": "none",
        "validator": None,
        "allow_prefixes": [],
        "allow_exact": [],
        "allow_case_insensitive": False,
        "label": None,
        "priority": 0,
        "stage": 0,
        "replace": None,
    }
    assert tors.Seg.digits(4, 8) == {
        "kind": "run",
        "charset": "digits",
        "min": 4,
        "max": 8,
        "maximal": False,
        "capture": False,
    }
    assert tors.Replace.mask_capture() == {"mode": "mask_capture", "mask": "***"}
    assert tors.Replace.token() == {"mode": "token", "prefix": None}


@pytest.mark.parametrize(
    "built, direct",
    [
        (
            tors.Rule.prefix("p", ["sk-"], min_tail=4),
            {"kind": "prefix", "name": "p", "prefixes": ["sk-"], "min_tail": 4},
        ),
        (
            tors.Rule.segment("s", [tors.Seg.literal("abc")]),
            {
                "kind": "segment",
                "name": "s",
                "segments": [tors.Seg.literal("abc")],
            },
        ),
        (
            tors.Rule.context("c", ["dob"], [tors.Seg.digits(8)], validator="calendar_date"),
            {
                "kind": "context",
                "name": "c",
                "phrases": ["dob"],
                "value_segments": [tors.Seg.digits(8)],
                "validator": "calendar_date",
            },
        ),
        (
            tors.Rule.kv("k", ["password"], replace=tors.Replace.literal("[x]")),
            {
                "kind": "kv",
                "name": "k",
                "keys": ["password"],
                "replace": tors.Replace.literal("[x]"),
            },
        ),
        (
            tors.Rule.builtin("b", "log:jwt_tokens", stage=2),
            {"kind": "builtin", "name": "b", "builtin": "log:jwt_tokens", "stage": 2},
        ),
        (
            tors.Rule.literals("l", ["alpha-secret"], left_boundary="token"),
            {
                "kind": "literals",
                "name": "l",
                "literals": ["alpha-secret"],
                "left_boundary": "token",
            },
        ),
    ],
)
def test_builder_and_direct_spec_are_interchangeable(
    built: dict[str, object], direct: dict[str, object]
) -> None:
    text = "sk-abc12345 dob 02/29/2024 ?password=x"
    assert tors.CompiledRedactor([built]).scrub(text) == tors.CompiledRedactor([direct]).scrub(
        text
    )
    assert tors.CompiledRedactor([built]).find_spans(text) == tors.CompiledRedactor(
        [direct]
    ).find_spans(text)


@pytest.mark.parametrize(
    ("build", "param"),
    [
        (lambda value: tors.Rule.prefix("p", value), "prefixes"),
        (lambda value: tors.Rule.literals("l", value), "literals"),
        (lambda value: tors.Rule.segment("s", value), "segments"),
        (lambda value: tors.Rule.context("c", value, [tors.Seg.digits(4)]), "phrases"),
        (lambda value: tors.Rule.context("c", ["dob"], value), "value_segments"),
        (lambda value: tors.Rule.kv("k", value), "keys"),
        (lambda value: tors.Rule.kv("k", ["password"], anchors=value), "anchors"),
        (
            lambda value: tors.Rule.kv("k", ["password"], quote_modes=value),
            "quote_modes",
        ),
        (lambda value: tors.Rule.prefix("p", ["sk-"], allow_prefixes=value), "allow_prefixes"),
        (lambda value: tors.Rule.prefix("p", ["sk-"], allow_exact=value), "allow_exact"),
        (lambda value: tors.Rule.url("u", schemes=value), "schemes"),
        (lambda value: tors.Rule.url("u", allow_hosts=value), "allow_hosts"),
    ],
    ids=lambda cell: cell if isinstance(cell, str) else "",
)
def test_a_bare_str_sequence_argument_is_refused_by_the_builder(
    build: object, param: str
) -> None:
    """``str`` satisfies ``Sequence[str]``, so ``list("Bearer")`` is a rule
    whose phrases are single letters — a rule that scans different text than
    the caller wrote. The engine refuses that value in the direct mapping
    schema, and the builders must refuse it identically or the two spellings
    stop being interchangeable.

    Red→green: before the guard the builder emitted ``['B', 'e', 'a', ...]``
    and ``CompiledRedactor([that])`` compiled happily, redacting every ``e``
    followed by digits.
    """
    with pytest.raises(TypeError, match=rf"{param} must be a sequence"):
        build("Bearer")  # type: ignore[operator]


# --- replacements ----------------------------------------------------------


def test_literal_template_and_drop_replacements() -> None:
    literal = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}]
    )
    assert literal.scrub("sk-abc12345") == "***"
    templated = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "sk",
                "label": "api key",
                "prefixes": ["sk-"],
                "min_tail": 4,
                "replace": {"mode": "template", "template": "<{label}|{rule}>"},
            }
        ]
    )
    assert templated.scrub("sk-abc12345") == "<api key|sk>"
    dropped = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "sk",
                "prefixes": ["sk-"],
                "min_tail": 4,
                "replace": {"mode": "drop"},
            }
        ]
    )
    assert dropped.scrub("a sk-abc12345 b") == "a  b"
    with pytest.raises(ValueError, match="placeholder"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "prefix",
                    "name": "sk",
                    "prefixes": ["sk-"],
                    "min_tail": 4,
                    "replace": {"mode": "template", "template": "{nope}"},
                }
            ]
        )


@pytest.mark.parametrize(
    ("salt", "expected"),
    [
        (None, digest(DEFAULT_SALT, "secret1234567890")),
        ("", digest("", "secret1234567890")),
        ("custom", digest("custom", "secret1234567890")),
    ],
)
def test_token_replacement_pins_every_salt_spelling(salt: str | None, expected: str) -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "token",
                "prefixes": ["secret"],
                "min_tail": 6,
                "replace": {"mode": "token", "prefix": "tok"},
            }
        ],
        salt=salt,
    )
    # Pinned golden digests: sha256(salt || match)'s first 12 hex chars.
    assert redactor.scrub("secret1234567890") == f"tok~{expected}"
    assert expected == {
        None: "a53aa2d1d971",
        "": "23f4d99f562b",
        "custom": "571dab0e0062",
    }[salt]


def test_template_rejects_an_unmatched_closing_brace_before_a_placeholder() -> None:
    with pytest.raises(ValueError, match="unmatched"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "prefix",
                    "name": "sk",
                    "prefixes": ["sk-"],
                    "min_tail": 4,
                    "replace": {"mode": "template", "template": "}{rule}"},
                }
            ]
        )


def test_template_substitutes_metadata_verbatim() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "actual-rule",
                "label": "{rule}",
                "prefixes": ["sk-"],
                "min_tail": 4,
                "replace": {"mode": "template", "template": "<{label}|{rule}>"},
            }
        ]
    )

    # Placeholder recognition belongs to the template, not to the metadata
    # inserted into it. A label that literally says `{rule}` stays literal.
    assert redactor.scrub("sk-abc12345") == "<{rule}|actual-rule>"


def test_context_drop_honours_the_value_redaction_target() -> None:
    value = tors.CompiledRedactor(
        [
            {
                "kind": "context",
                "name": "auth",
                "phrases": ["bearer"],
                "value_segments": [{"kind": "run", "charset": "token", "min": 6}],
                "redact_target": "value",
                "replace": tors.Replace.drop(),
            }
        ]
    )
    full = tors.CompiledRedactor(
        [
            {
                "kind": "context",
                "name": "auth",
                "phrases": ["bearer"],
                "value_segments": [{"kind": "run", "charset": "token", "min": 6}],
                "redact_target": "full",
                "replace": tors.Replace.drop(),
            }
        ]
    )

    assert value.scrub("Bearer secret123") == "Bearer "
    assert full.scrub("Bearer secret123") == ""


def test_context_empty_capture_after_a_cached_suffix_does_not_panic() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "context",
                "name": "digits",
                "phrases": ["a", "b1"],
                "value_segments": [tors.Seg.run("non_ws_delim", min=0)],
                "sep_chars": " :",
                "max_sep_bytes": 1,
                "left_boundary": "none",
                "right_boundary": "none",
                "validator": "has_digit",
            }
        ]
    )

    # The `a` candidate caches suffixes for `:b1:`. The overlapping `b1`
    # candidate then has an empty capture at the same end; it is invalid,
    # not an index past the cached verdicts.
    assert redactor.scrub("a :b1:") == "a ***"


def test_context_mask_capture_covers_the_whole_value_not_a_marked_subsegment() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "context",
                "name": "field",
                "phrases": ["id"],
                "sep_chars": ":",
                "value_segments": [
                    {"kind": "literal", "value": "abc", "capture": True},
                    {"kind": "literal", "value": "def"},
                ],
                "replace": tors.Replace.mask_capture(),
            }
        ]
    )

    assert redactor.scrub("id:abcdef") == "id:***"


def test_mask_capture_preserves_the_frame_and_validates_the_capture() -> None:
    prefix = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "sk",
                "prefixes": ["sk-"],
                "min_tail": 4,
                "replace": tors.Replace.mask_capture(),
            }
        ]
    )
    assert prefix.scrub("sk-abc12345") == "sk-***"
    context = tors.CompiledRedactor(
        [
            {
                "kind": "context",
                "name": "bearer",
                "phrases": ["bearer"],
                "value_segments": [{"kind": "run", "charset": "token", "min": 6}],
                "replace": tors.Replace.mask_capture("###"),
            }
        ]
    )
    assert context.scrub("Bearer secret1234567890") == "Bearer ###"
    kv = tors.CompiledRedactor(
        [
            {
                "kind": "kv",
                "name": "password",
                "keys": ["password"],
                "replace": tors.Replace.mask_capture(),
            }
        ]
    )
    assert kv.scrub("?password=hunter2") == "?password=***"
    captured = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "card",
                "segments": [
                    {"kind": "literal", "value": "card:"},
                    {"kind": "run", "charset": "digits", "min": 16, "max": 16, "maximal": False,
                     "capture": True},
                ],
                "validator": "luhn",
                "replace": tors.Replace.mask_capture(),
            }
        ]
    )
    assert captured.scrub("card:4111111111111111") == "card:***"
    # The validator checks the CAPTURE: the frame is not a Luhn number, so a
    # rule validating the full span would never fire.
    assert captured.scrub("card:4111111111111112") == "card:4111111111111112"


# --- validators ------------------------------------------------------------


@pytest.mark.parametrize(
    ("validator", "value_segments", "good", "bad"),
    [
        ("luhn", [{"kind": "run", "charset": "digits", "min": 16, "max": 16, "maximal": False}],
         "4111111111111111", "4111111111111112"),
        ("iban_mod97", [{"kind": "run", "charset": "alnum", "min": 15, "max": 34}],
         "GB82WEST12345698765432", "GB82WEST12345698765433"),
        ("ipv4", [{"kind": "run", "charset": {"chars": "0123456789."}, "min": 7, "max": 15}],
         "192.168.0.1", "256.0.0.1"),
        ("us_ssn", [{"kind": "run", "charset": {"chars": "0123456789-"}, "min": 11, "max": 11}],
         "123-45-6789", "666-45-6789"),
        ("us_aba_routing", [{"kind": "run", "charset": "digits", "min": 9, "max": 9}],
         "021000021", "021000022"),
        ("us_npi_luhn", [{"kind": "run", "charset": "digits", "min": 10, "max": 10}],
         "1234567893", "1234567890"),
        ("has_digit", [{"kind": "run", "charset": "non_ws_delim", "min": 4}], "ab1d", "abxd"),
        ("geo_coordinates",
         [{"kind": "run", "charset": {"chars": "-0123456789, ."}, "min": 5, "max": 24}],
         "37.7749, -122.4194", "95.1234, 10.1234"),
        ("calendar_date",
         [{"kind": "run", "charset": {"chars": "0123456789/-"}, "min": 8, "max": 10}],
         "02/29/2024", "02/29/2023"),
    ],
)
def test_every_validator_gates_its_rule(
    validator: str,
    value_segments: list[dict[str, object]],
    good: str,
    bad: str,
) -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "context",
                "name": "field",
                "phrases": ["id"],
                "sep_chars": " \t:",
                "value_segments": value_segments,
                "validator": validator,
                "right_boundary": "none",
            }
        ]
    )
    assert redactor.scrub(f"id: {good}") == "id: ***"
    assert redactor.scrub(f"id: {bad}") == f"id: {bad}"


def test_unknown_validator_is_refused() -> None:
    with pytest.raises(ValueError, match="validator"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "prefix",
                    "name": "x",
                    "prefixes": ["a"],
                    "min_tail": 1,
                    "validator": "regex",
                }
            ]
        )


@pytest.mark.parametrize(
    ("charset", "member", "outsider"),
    [
        ("alnum", "1", "-"),
        ("alpha", "a", "1"),
        ("digits", "7", "a"),
        ("hex", "f", "g"),
        ("upper_alnum", "A", "a"),
        ("token", "_", "."),
        ("token_dot", ".", "/"),
        ("base64", "+", "!"),
        ("path_seg", "-", "/"),
        ("non_ws_delim", "!", " "),
    ],
)
def test_each_named_charset_spec(charset: str, member: str, outsider: str) -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "two",
                "segments": [
                    {"kind": "run", "charset": charset, "min": 2, "max": 2, "maximal": False}
                ],
                "left_boundary": "none",
                "right_boundary": "none",
            }
        ]
    )
    assert redactor.scrub(member * 2) == "***"
    assert redactor.scrub(member + outsider) == member + outsider


# --- staging ---------------------------------------------------------------


def test_four_stages_run_in_order_and_each_sees_the_previous_output() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "first",
                "prefixes": ["aaa"],
                "min_tail": 1,
                "tail_charset": {"chars": "xyz"},
                "left_boundary": "none",
                "replace": tors.Replace.literal("<one>"),
                "stage": 0,
            },
            {
                "kind": "segment",
                "name": "second",
                "segments": [{"kind": "literal", "value": "<one>"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.literal("<two>"),
                "stage": 1,
            },
            {
                "kind": "segment",
                "name": "third",
                "segments": [{"kind": "literal", "value": "<two>"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.literal("<three>"),
                "stage": 2,
            },
            {
                "kind": "segment",
                "name": "fourth",
                "segments": [{"kind": "literal", "value": "<three>"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.literal("<four>"),
                "stage": 3,
            },
        ]
    )
    # Each stage's literal is the next stage's prefix, so the chain only
    # reaches "<four>" if every stage scanned the previous output.
    assert redactor.scrub("aaaxyz") == "<four>"


def test_stage_outside_the_range_is_refused() -> None:
    with pytest.raises(ValueError, match="stage"):
        tors.CompiledRedactor(
            [{"kind": "prefix", "name": "x", "prefixes": ["a"], "min_tail": 1, "stage": 4}]
        )


# --- bounded multi-round convergence ---------------------------------------


def _rewrite(name: str, stage: int, source: str, replacement: str) -> dict[str, object]:
    """A literal rule at ``stage`` that rewrites ``source`` to ``replacement``."""
    return tors.Rule.literals(name, [source], stage=stage, replace=replacement)


def _two_link_cascade() -> list[dict[str, object]]:
    """Stage 1 turns ``G`` into ``XY`` and stage 0 expands ``XY``, so no
    single pass can see both links of the chain."""
    return [_rewrite("grow", 1, "G", "XY"), _rewrite("expand", 0, "XY", "abcdefghijkl")]


def _three_link_cascade() -> list[dict[str, object]]:
    """One link per stage, so reaching the redaction takes three rounds."""
    return [
        _rewrite("third", 2, "ccc", "bbb"),
        _rewrite("second", 1, "bbb", "aaa"),
        _rewrite("first", 0, "aaa", "***"),
    ]


def _expect_round_refusal(call: Callable[[], object]) -> None:
    with pytest.raises(ValueError) as refused:
        call()
    assert getattr(refused.value, "kind", None) == "round_limit_exceeded"


def _expect_report_refusals(redactor: tors.CompiledRedactor, text: str) -> None:
    """The report and resolved-span answers that must refuse a non-converged
    scan, whatever the overflow policy says."""
    for call in (
        lambda: redactor.scrub_report(text),
        lambda: redactor.find_spans(text),
        lambda: redactor.find_spans_folded(text, mode="ascii_printable"),
    ):
        _expect_round_refusal(call)


def test_max_rounds_is_validated_at_compile_time() -> None:
    for max_rounds in (1, 32):
        tors.CompiledRedactor([], max_rounds=max_rounds)
    for max_rounds in (0, -1, 33, 2**128):
        with pytest.raises(ValueError, match="max_rounds") as refused:
            tors.CompiledRedactor([], max_rounds=max_rounds)
        assert getattr(refused.value, "kind", None) == "refused"
    # An omitted keyword takes the default, but an explicit `None`, `bool`,
    # float, or str is refused rather than read as one round.
    for refused_value in (None, False, True, 1.5, "2"):
        with pytest.raises(TypeError):
            tors.CompiledRedactor([], max_rounds=refused_value)  # type: ignore[arg-type]


def test_spec_integer_parser_ceiling_is_u32_max_with_narrow_semantic_caps() -> None:
    ceiling = 2**32 - 1
    over = ceiling + 1

    def prefix(**fields: object) -> dict[str, object]:
        return {
            "kind": "prefix",
            "name": "x",
            "prefixes": ["sk-"],
            "min_tail": 1,
            **fields,
        }

    def segment(segment_field: dict[str, object]) -> dict[str, object]:
        return {"kind": "segment", "name": "x", "segments": [segment_field]}

    parser_bounded = [
        ("min_tail", lambda value: prefix(min_tail=value)),
        ("max_tail", lambda value: prefix(max_tail=value)),
        (
            "min",
            lambda value: segment(
                {"kind": "run", "charset": "digits", "min": value}
            ),
        ),
        (
            "max",
            lambda value: segment(
                {"kind": "run", "charset": "digits", "min": 1, "max": value}
            ),
        ),
        (
            "min_parts",
            lambda value: segment(
                {
                    "kind": "delimited",
                    "delim": "/",
                    "charset": "digits",
                    "min_parts": value,
                }
            ),
        ),
        (
            "max_parts",
            lambda value: segment(
                {
                    "kind": "delimited",
                    "delim": "/",
                    "charset": "digits",
                    "min_parts": 1,
                    "max_parts": value,
                }
            ),
        ),
        (
            "min_part_len",
            lambda value: segment(
                {
                    "kind": "delimited",
                    "delim": "/",
                    "charset": "digits",
                    "min_part_len": value,
                }
            ),
        ),
        (
            "max_part_len",
            lambda value: segment(
                {
                    "kind": "delimited",
                    "delim": "/",
                    "charset": "digits",
                    "min_part_len": 1,
                    "max_part_len": value,
                }
            ),
        ),
    ]
    for field, build in parser_bounded:
        tors.CompiledRedactor([build(ceiling)])
        with pytest.raises(ValueError, match=field) as refused:
            tors.CompiledRedactor([build(over)])
        assert getattr(refused.value, "kind", None) == "refused"
        assert f"{field} must be an integer in 0..={ceiling}" in str(refused.value)

    for field, build, semantic in [
        (
            "max_sep_bytes",
            lambda value: {
                "kind": "context",
                "name": "x",
                "phrases": ["id"],
                "value_segments": [{"kind": "run", "charset": "digits", "min": 1}],
                "max_sep_bytes": value,
            },
            "max_sep_bytes must be in 1..=32",
        ),
        (
            "max",
            lambda value: segment(
                {
                    "kind": "repeat",
                    "item": {"kind": "literal", "value": "a"},
                    "min": 1,
                    "max": value,
                }
            ),
            "repeat max must be in 1..=16",
        ),
        (
            "min",
            lambda value: segment(
                {
                    "kind": "repeat",
                    "item": {"kind": "literal", "value": "a"},
                    "min": value,
                    "max": 1,
                }
            ),
            "repeat min must be <= max",
        ),
    ]:
        with pytest.raises(ValueError, match=semantic) as semantic_refusal:
            tors.CompiledRedactor([build(ceiling)])
        assert getattr(semantic_refusal.value, "kind", None) == "refused"
        with pytest.raises(ValueError, match=field) as parser_refusal:
            tors.CompiledRedactor([build(over)])
        assert getattr(parser_refusal.value, "kind", None) == "refused"
        assert f"{field} must be an integer in 0..={ceiling}" in str(parser_refusal.value)

    with pytest.raises(ValueError, match="max_rounds must be in 1..=32") as semantic_rounds:
        tors.CompiledRedactor([], max_rounds=ceiling)
    assert getattr(semantic_rounds.value, "kind", None) == "refused"
    with pytest.raises(ValueError, match="max_rounds must be an integer in 0..=") as rounds:
        tors.CompiledRedactor([], max_rounds=over)
    assert getattr(rounds.value, "kind", None) == "refused"

    for field in ("max_spans", "max_input_chars"):
        tors.CompiledRedactor([], **{field: ceiling})
        expected = f"{field} must be an integer in 0..={ceiling}"
        with pytest.raises(ValueError, match=expected) as refused:
            tors.CompiledRedactor([], **{field: over})
        assert getattr(refused.value, "kind", None) == "refused"


def test_one_round_is_the_single_pass_every_earlier_release_shipped() -> None:
    doubled = [_rewrite("double", 0, "a", "aa")]
    assert tors.CompiledRedactor(doubled).scrub("a") == "aa"
    assert tors.CompiledRedactor(doubled, max_rounds=1).scrub("a") == "aa"
    assert tors.CompiledRedactor(_two_link_cascade()).scrub("G") == "XY"


def test_a_rule_that_keeps_matching_its_own_output_refuses_at_two_rounds() -> None:
    redactor = tors.CompiledRedactor([_rewrite("double", 0, "a", "aa")], max_rounds=2)
    with pytest.raises(
        ValueError,
        match=r'max_rounds exceeded: still changing after 2 rounds \(rule "double" in stage 0\)',
    ) as refused:
        redactor.scrub("a")
    assert getattr(refused.value, "kind", None) == "round_limit_exceeded"

    # The round-limit diagnostic names the offending rule and stage without
    # echoing matched input bytes.
    secret = "SECRET_TOKEN_987654"
    secret_loop = tors.CompiledRedactor(
        [_rewrite("secret_loop", 1, secret, secret + secret)], max_rounds=2
    )
    with pytest.raises(
        ValueError,
        match=(
            r'max_rounds exceeded: still changing after 2 rounds '
            r'\(rule "secret_loop" in stage 1\)'
        ),
    ) as secret_refused:
        secret_loop.scrub(secret)
    assert getattr(secret_refused.value, "kind", None) == "round_limit_exceeded"
    assert secret not in str(secret_refused.value)


def test_a_second_round_converges_a_two_link_cascade() -> None:
    redactor = tors.CompiledRedactor(_two_link_cascade(), max_rounds=2)
    assert redactor.scrub("G") == "abcdefghijkl"
    report = redactor.scrub_report("G")
    assert report == {
        "text": "abcdefghijkl",
        "counts": {"grow": 1, "expand": 1},
        "spans": [
            {"start": 0, "end": 1, "rule": "grow", "label": "grow"},
            {"start": 0, "end": 1, "rule": "expand", "label": "expand"},
        ],
    }
    assert report["spans"] == redactor.find_spans("G")
    assert report["spans"] == redactor.find_spans_folded("G", mode="ascii_printable")
    assert redactor.scrub_folded("G", mode="ascii_printable") == "abcdefghijkl"
    # One edit per round, so two spans are charged and the confirmation pass
    # behind the spent budget charges nothing.
    assert tors.CompiledRedactor(_two_link_cascade(), max_rounds=2, max_spans=2).scrub("G") == (
        "abcdefghijkl"
    )
    with pytest.raises(ValueError, match="max_spans"):
        tors.CompiledRedactor(_two_link_cascade(), max_rounds=2, max_spans=1).scrub("G")


def test_multi_round_reports_keep_python_character_coordinates() -> None:
    redactor = tors.CompiledRedactor(
        [_rewrite("grow", 1, "G", "XY"), _rewrite("expand", 0, "XY", "é")],
        max_rounds=2,
    )
    text = "😀G"
    spans = [
        {"start": 1, "end": 2, "rule": "grow", "label": "grow"},
        {"start": 1, "end": 2, "rule": "expand", "label": "expand"},
    ]

    report = redactor.scrub_report(text)
    assert report["text"] == "😀é"
    assert report["spans"] == spans
    assert redactor.find_spans(text) == spans
    assert redactor.find_spans_folded(text, mode="nfkc_invisible") == spans


def test_a_third_link_refuses_at_two_rounds_and_converges_at_three() -> None:
    with pytest.raises(ValueError, match="max_rounds") as refused:
        tors.CompiledRedactor(_three_link_cascade(), max_rounds=2).scrub("ccc")
    assert getattr(refused.value, "kind", None) == "round_limit_exceeded"
    assert tors.CompiledRedactor(_three_link_cascade(), max_rounds=3).scrub("ccc") == "***"


def test_a_self_idempotent_rule_is_charged_once_across_rounds() -> None:
    # `password=<value>` renders `password=***`, so round 1 re-fires the same
    # rule on its own output and reproduces those bytes. That second match
    # must charge nothing: one span is the whole budget.
    redactor = tors.CompiledRedactor([tors.Rule.kv("kv", ["password"])], max_rounds=2, max_spans=1)
    assert redactor.scrub("password=hunter2") == "password=***"
    assert redactor.scrub_report("password=hunter2") == {
        "text": "password=***",
        "counts": {"kv": 1},
        "spans": [{"start": 0, "end": 16, "rule": "kv", "label": "kv"}],
    }
    # Round 0 changes no bytes on its own output, so the scan answers the
    # argument object itself.
    already_clean = "password=***"
    assert redactor.scrub(already_clean) is already_clean
    # The same suppression covers a URL rule that rewrites one URL to another.
    url_rule = tors.Rule.url("link", replace="https://masked.test")
    masked = tors.CompiledRedactor([url_rule], max_rounds=2, max_spans=1)
    assert masked.scrub("https://secret.test/path") == "https://masked.test"
    assert masked.scrub_report("https://secret.test/path")["counts"] == {"link": 1}


def test_multi_round_outputs_are_not_bound_by_max_input_chars() -> None:
    # `max_input_chars` admits input, never an intermediate or final output: a
    # 95-scalar input may converge to 106 scalars under a 100-scalar cap.
    text = "a" * 50 + "G" + "a" * 44
    capped = tors.CompiledRedactor(_two_link_cascade(), max_rounds=2, max_input_chars=100)
    assert len(capped.scrub(text)) == 106
    assert len(capped.scrub_folded(text, mode="ascii_printable")) == 106
    with pytest.raises(ValueError, match="max_input_chars") as refused:
        capped.scrub("a" * 101)
    assert getattr(refused.value, "kind", None) == "input_limit_exceeded"
    assert tors.CompiledRedactor(_two_link_cascade(), max_rounds=2).scrub("G") == "abcdefghijkl"


def test_the_growth_ceiling_refuses_a_runaway_later_round() -> None:
    # A 100-byte input and a 101-byte first round leave the ceiling at its
    # 64 KiB floor, so only the second round's expansion decides the outcome.
    text = "a" * 50 + "G" + "a" * 49

    def specs(expansion: str) -> list[dict[str, object]]:
        return [_rewrite("grow", 1, "G", "XY"), _rewrite("expand", 0, "XY", expansion)]

    assert len(tors.CompiledRedactor(specs("z" * 65_437), max_rounds=2).scrub(text)) == 65_536
    with pytest.raises(
        ValueError,
        match=(
            r"max_rounds growth ceiling exceeded: 65536 bytes from a 100-byte input "
            r'and a 101-byte first round \(rule "expand" in stage 0\)'
        ),
    ) as refused:
        tors.CompiledRedactor(specs("z" * 65_438), max_rounds=2).scrub(text)
    assert getattr(refused.value, "kind", None) == "round_limit_exceeded"

    # The growth-ceiling diagnostic names the offending rule and stage without
    # echoing matched input bytes.
    secret = "SECRET_GROWTH_TOKEN_987654"
    secret_growth = tors.CompiledRedactor(
        [
            _rewrite("seed", 2, secret, "TRIGGER"),
            _rewrite("burst", 1, "TRIGGER", "Z" * 35_000),
        ],
        max_rounds=2,
    )
    with pytest.raises(
        ValueError,
        match=r'max_rounds growth ceiling exceeded: .*\(rule "burst" in stage 1\)',
    ) as secret_refused:
        secret_growth.scrub(f"{secret} {secret}")
    assert getattr(secret_refused.value, "kind", None) == "round_limit_exceeded"
    assert secret not in str(secret_refused.value)
    assert "TRIGGER" not in str(secret_refused.value)


@pytest.mark.parametrize(
    ("specs", "text"),
    [
        (lambda: [_rewrite("double", 0, "a", "aa")], "a"),
        (
            lambda: [
                _rewrite("grow", 1, "G", "XY"),
                _rewrite("expand", 0, "XY", "z" * 65_438),
            ],
            "a" * 50 + "G" + "a" * 49,
        ),
    ],
    ids=["round-budget", "growth-ceiling"],
)
def test_round_refusals_route_through_the_limit_policy(
    specs: Callable[[], list[dict[str, object]]], text: str
) -> None:
    throwing = tors.CompiledRedactor(specs(), max_rounds=2)
    redacting = tors.CompiledRedactor(
        specs(),
        max_rounds=2,
        on_limit_exceeded="redact",
        overflow_replacement="[overflow]",
    )
    _expect_round_refusal(lambda: throwing.scrub(text))
    _expect_round_refusal(lambda: throwing.scrub_folded(text, mode="ascii_printable"))
    # The policy answers the two scrubs fail-closed; a report or a resolved
    # span list can never be fabricated from a scan that did not converge.
    assert redacting.scrub(text) == "[overflow]"
    assert redacting.scrub_folded(text, mode="ascii_printable") == "[overflow]"
    _expect_report_refusals(throwing, text)
    _expect_report_refusals(redacting, text)


def test_single_input_methods_stay_on_original_coordinates_across_rounds() -> None:
    redactor = tors.CompiledRedactor(_two_link_cascade(), max_rounds=2)
    # `expand` fires only on a later round's `XY`; the single-input
    # classification and the unresolved span report may not see it on `G`.
    assert redactor.contains("G") is True
    assert redactor.contains_folded("G", mode="ascii_printable") is True
    assert redactor.matched_labels("G") == ["grow"]
    assert redactor.matched_labels_folded("G", mode="ascii_printable") == ["grow"]
    unresolved = redactor.find_spans("G", resolve_overlaps=False)
    assert unresolved == [{"start": 0, "end": 1, "rule": "grow", "label": "grow"}]
    assert (
        redactor.find_spans_folded("G", mode="ascii_printable", resolve_overlaps=False)
        == unresolved
    )


# --- the scan methods ------------------------------------------------------


def test_scrub_returns_the_identical_object_when_nothing_fires() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}]
    )
    text = "nothing sensitive"
    assert redactor.scrub(text) is text
    assert redactor.scrub("sk-abc12345") == "***"


def test_scrub_returns_the_identical_object_when_a_replacement_reproduces_the_input() -> None:
    text = "sk-abcd"
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4, replace=text)]
    )

    assert redactor.contains(text) is True
    assert redactor.find_spans(text)
    assert redactor.scrub(text) is text


def test_contains_answers_the_fire_predicate() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}]
    )
    assert redactor.contains("x sk-abc12345 y") is True
    assert redactor.contains("x y") is False


def test_matched_labels_classifies_what_fired_sorted_and_deduplicated() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.prefix("z_last", ["ZED"], min_tail=1, label="credential"),
            tors.Rule.prefix("a_first", ["ALPHA"], min_tail=1, label="credential"),
            tors.Rule.kv("password", ["password"], label="credential"),
            tors.Rule.builtin("jwt", "log:jwt_tokens", label="token"),
        ]
    )
    # Two rules share one label, so the classification names that kind once.
    assert redactor.matched_labels("ALPHAa ZEDb") == ["credential"]
    assert redactor.matched_labels("x y") == []
    # A label classifies where `counts` accounts per rule name.
    assert redactor.scrub_report("account=ALPHAa")["counts"] == {"a_first": 1}
    # The label set is the labels `find_spans` reports without overlap
    # resolution, so a resolved winner cannot hide a rule that matched.
    overlap = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "abc",
                "label": "outer",
                "segments": [{"kind": "literal", "value": "abcdefghij"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
            {
                "kind": "segment",
                "name": "bcd",
                "label": "inner",
                "segments": [{"kind": "literal", "value": "fghijklmno"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
        ]
    )
    assert overlap.matched_labels("abcdefghijklmno") == ["inner", "outer"]
    assert len(overlap.find_spans("abcdefghijklmno")) == 1


def test_matched_labels_fails_closed_and_ignores_the_span_budget() -> None:
    rules = [tors.Rule.prefix("sk", ["sk-"], min_tail=4)]
    # No span is materialized, so `max_spans` cannot bound the classification.
    unbounded = tors.CompiledRedactor(rules, max_spans=0)
    assert unbounded.matched_labels("sk-abc12345 sk-def67890") == ["sk"]
    assert unbounded.matched_labels_folded("sk-abc12345 sk-def67890") == ["sk"]
    with pytest.raises(ValueError) as over_budget:
        unbounded.scrub("sk-abc12345 sk-def67890")
    assert getattr(over_budget.value, "kind", None) == "span_limit_exceeded"
    # Under the redact policy `contains` answers True; a classification that
    # never examined the text must not look clean, so it raises.
    policy = tors.CompiledRedactor(
        rules,
        max_input_chars=4,
        on_limit_exceeded="redact",
        overflow_replacement="[too long]",
    )
    assert policy.contains("sk-abc12345") is True
    with pytest.raises(ValueError) as raised:
        policy.matched_labels("sk-abc12345")
    assert getattr(raised.value, "kind", None) == "input_limit_exceeded"
    with pytest.raises(ValueError) as folded:
        policy.matched_labels_folded("sk-abc12345")
    assert getattr(folded.value, "kind", None) == "input_limit_exceeded"
    # The fold's own output cap is also fail-closed under the redact policy.
    fold_policy = tors.CompiledRedactor(
        rules, on_limit_exceeded="redact", overflow_replacement="[too long]"
    )
    with pytest.raises(ValueError) as fold_cap:
        fold_policy.matched_labels_folded("sk-abc12345", max_chars=4)
    assert getattr(fold_cap.value, "kind", None) == "char_limit_exceeded"
    # An incoherent option is an argument refusal, not an overflow answer.
    with pytest.raises(ValueError) as invalid_fold:
        policy.matched_labels_folded(
            "sk-abc12345", mode="ascii_printable", fold_fullstop=True
        )
    assert getattr(invalid_fold.value, "kind", None) == "refused"


def test_matched_labels_folded_classifies_both_lanes() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.prefix("cennan", ["w-"], min_tail=32, tail_charset="token_dot"),
            tors.Rule.literals("token", ["raw-token"]),
        ]
    )
    evasion = "w-\u200b" + "a" * 32
    assert redactor.matched_labels(evasion) == []
    assert redactor.matched_labels_folded(evasion, mode="ascii_printable") == ["cennan"]
    mixed = f"raw-token {evasion}"
    assert redactor.matched_labels_folded(mixed, mode="ascii_printable") == [
        "cennan",
        "token",
    ]
    for text in [evasion, mixed, "nothing", ""]:
        labels = redactor.matched_labels_folded(text, mode="ascii_printable")
        assert bool(labels) is redactor.contains_folded(text, mode="ascii_printable")
    # An incoherent fold option refuses rather than answering an empty set.
    with pytest.raises(ValueError, match="fold_fullstop"):
        redactor.matched_labels_folded("x", mode="ascii_printable", fold_fullstop=True)
    # A rule-free classification still folds far enough to enforce its cap.
    empty = tors.CompiledRedactor([])
    assert empty.matched_labels_folded("abc", max_chars=3) == []
    with pytest.raises(ValueError) as empty_cap:
        empty.matched_labels_folded("abc", max_chars=2)
    assert getattr(empty_cap.value, "kind", None) == "char_limit_exceeded"


@pytest.mark.parametrize(
    "builder",
    [
        lambda label: tors.Rule.builtin("b", "secret:aws_access_key", label=label),
        lambda label: tors.Rule.prefix("p", ["sk-"], min_tail=4, label=label),
        lambda label: tors.Rule.literals("l", ["alpha-secret"], label=label),
        lambda label: tors.Rule.segment(
            "s", [tors.Seg.literal("abcdefghij")], label=label
        ),
        lambda label: tors.Rule.context(
            "c", ["dob"], [tors.Seg.digits(8)], label=label
        ),
        lambda label: tors.Rule.kv("k", ["password"], label=label),
    ],
    ids=["builtin", "prefix", "literals", "segment", "context", "kv"],
)
@given(
    text=st.lists(
        st.sampled_from(
            [
                "abcdefghij",
                "alpha-secret",
                "sk-",
                "password=",
                "dob ",
                "12345678",
                "AKIAIOSFODNN7EXAMPLE",
                "a",
                "b",
                "-",
                "=",
                "&",
                " ",
                "9",
                "\u200b",
            ]
        ),
        max_size=8,
    ).map("".join)
)
@settings(max_examples=200, deadline=None)
def test_matched_labels_match_unresolved_spans_and_fire_predicates(
    builder: Any, text: str
) -> None:
    """Raw and folded classifications equal their unresolved span labels and
    are non-empty exactly when the corresponding fire predicate answers."""
    redactor = tors.CompiledRedactor([builder("kind")])
    labels = redactor.matched_labels(text)
    expected = sorted({span["label"] for span in redactor.find_spans(text, resolve_overlaps=False)})
    assert labels == expected
    assert bool(labels) is redactor.contains(text)

    # The generated zero-width spaces make this a mutated-fold lane as well as
    # an identity lane; ascii_printable drops them before detection.
    folded_labels = redactor.matched_labels_folded(text, mode="ascii_printable")
    folded_expected = sorted(
        {
            span["label"]
            for span in redactor.find_spans_folded(
                text, mode="ascii_printable", resolve_overlaps=False
            )
        }
    )
    assert folded_labels == folded_expected
    assert bool(folded_labels) is redactor.contains_folded(text, mode="ascii_printable")


def test_find_spans_reports_codepoints_and_both_resolution_modes() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "abc",
                "segments": [{"kind": "literal", "value": "abcdefghij"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
            {
                "kind": "segment",
                "name": "bcd",
                "segments": [{"kind": "literal", "value": "fghijklmno"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
        ]
    )
    assert redactor.find_spans("abcdefghijklmno") == [
        {"start": 0, "end": 15, "rule": "abc", "label": "abc"}
    ]
    raw = redactor.find_spans("abcdefghijklmno", resolve_overlaps=False)
    assert [(span["start"], span["end"], span["rule"]) for span in raw] == [
        (0, 10, "abc"),
        (5, 15, "bcd"),
    ]
    # Codepoint indices, not bytes.
    accented = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "acute",
                "segments": [{"kind": "literal", "value": "é"}],
                "left_boundary": "none",
                "right_boundary": "none",
            }
        ]
    )
    assert accented.find_spans("é!") == [{"start": 0, "end": 1, "rule": "acute", "label": "acute"}]


def test_kv_preserve_key_applies_to_every_replacement_but_drop() -> None:
    text = "?password=hunter2&x=1"
    # literal / template / token keep the key and delimiter...
    for replace in (
        {"mode": "literal", "value": "***"},
        {"mode": "template", "template": "<{rule}>"},
        {"mode": "token", "prefix": "pw"},
    ):
        redactor = tors.CompiledRedactor(
            [{"kind": "kv", "name": "password", "keys": ["password"], "replace": replace}]
        )
        assert redactor.scrub(text).startswith("?password=")
    # ...and a drop removes the pair whole.
    dropped = tors.CompiledRedactor(
        [
            {
                "kind": "kv",
                "name": "password",
                "keys": ["password"],
                "replace": {"mode": "drop"},
            }
        ]
    )
    assert dropped.scrub(text) == "?&x=1"


def test_escape_carveouts_admit_a_marker_behind_an_escape() -> None:
    text = "x%2Fsk-abc12345"
    plain = {"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}
    assert tors.CompiledRedactor([plain]).scrub(text) == text
    carved = {**plain, "escape_carveouts": True}
    assert tors.CompiledRedactor([carved]).scrub(text) == "x%2F***"


def test_scrub_report_agrees_with_scrub_and_counts_only_winners() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "outer",
                "priority": 10,
                "segments": [{"kind": "literal", "value": "abcdefghij"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.literal("<A>"),
            },
            {
                "kind": "segment",
                "name": "inner",
                "segments": [{"kind": "literal", "value": "fghijklmno"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
        ]
    )
    report = redactor.scrub_report("abcdefghijklmno!")
    assert report["text"] == redactor.scrub("abcdefghijklmno!")
    assert report["text"] == "<A>!"
    assert report["counts"] == {"outer": 1}
    assert report["spans"] == [{"start": 0, "end": 15, "rule": "outer", "label": "outer"}]


def test_scrub_report_counts_merge_same_name_rules_in_first_fire_order() -> None:
    # Two rules share a name: the report keeps one count entry per name, where
    # that name first fired, and merges every rule's hits into it.
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "shared",
                "segments": [{"kind": "literal", "value": "aa"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
            {
                "kind": "segment",
                "name": "other",
                "segments": [{"kind": "literal", "value": "bb"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
            {
                "kind": "segment",
                "name": "shared",
                "segments": [{"kind": "literal", "value": "cc"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
        ]
    )
    report = redactor.scrub_report("cc bb aa aa")
    assert list(report["counts"].items()) == [("shared", 3), ("other", 1)]
    assert report["text"] == redactor.scrub("cc bb aa aa") == "*** *** *** ***"
    assert redactor.scrub_report("nothing")["counts"] == {}


def test_span_reports_are_ordered_by_input_start_across_rules_and_stages() -> None:
    late = {
        "kind": "segment",
        "name": "late",
        "segments": [{"kind": "literal", "value": "zz"}],
        "left_boundary": "none",
        "right_boundary": "none",
        "stage": 0,
    }
    early = {
        "kind": "segment",
        "name": "early",
        "segments": [{"kind": "literal", "value": "aa"}],
        "left_boundary": "none",
        "right_boundary": "none",
        "stage": 1,
    }
    redactor = tors.CompiledRedactor([late, early])

    expected = [
        {"start": 0, "end": 2, "rule": "early", "label": "early"},
        {"start": 4, "end": 6, "rule": "late", "label": "late"},
    ]
    assert redactor.find_spans("aa  zz") == expected
    assert redactor.scrub_report("aa  zz")["spans"] == expected

    raw = tors.CompiledRedactor([late, {**early, "stage": 0}]).find_spans(
        "aa  zz", resolve_overlaps=False
    )
    assert raw == expected


def test_a_rejected_segment_match_does_not_hide_a_valid_overlap() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "card",
                "segments": [
                    {"kind": "run", "charset": "digits", "min": 1, "capture": True},
                    {"kind": "literal", "value": "x"},
                ],
                "left_boundary": "none",
                "right_boundary": "none",
                "validator": "luhn",
            }
        ]
    )
    text = "1378282246310005x"
    # The 16-digit outer capture is Luhn-invalid, while the overlapping
    # 15-digit capture at byte 1 is valid. Filtering the outer candidate must
    # not spend its whole span and suppress the valid inner candidate.
    assert tors.scrub_pii(text[:-1], rules=["credit_card"]) == text[:-1]
    assert tors.scrub_pii(text[1:-1], rules=["credit_card"]).startswith("cc~")

    assert redactor.scrub(text) == "1***"


def test_a_rejected_kv_match_does_not_hide_a_valid_nested_match() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "card",
                ["password"],
                key_match="substring",
                anchors=[],
                quote_modes=["unquoted"],
                validator="luhn",
            )
        ]
    )
    text = "password=x:password=378282246310005"

    # The outer value is not a card. The nested pair's value is Luhn-valid
    # and must not be spent merely because it sits inside that outer value.
    assert redactor.scrub(text) == "password=x:password=***"
    assert redactor.contains(text)
    assert redactor.find_spans(text) == [
        {"start": 11, "end": 35, "rule": "card", "label": "card"}
    ]


def test_folded_rejected_segment_match_does_not_hide_a_valid_overlap() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "card",
                [
                    tors.Seg.run("digits", min=1, capture=True),
                    tors.Seg.literal("x"),
                ],
                left_boundary="none",
                right_boundary="none",
                validator="luhn",
            )
        ]
    )
    # NFKC folds only the terminator; both candidate captures remain ASCII
    # digits, so the direct scan is a control for the checksum verdicts.
    assert redactor.scrub("1378282246310005x") == "1***"

    assert redactor.scrub_folded("1378282246310005ｘ") == "1***"
    assert redactor.contains_folded("1378282246310005ｘ") is True


def test_scrub_report_spans_are_input_coordinates_across_stages() -> None:
    redactor = tors.CompiledRedactor(
        [
            {"kind": "builtin", "name": "userinfo", "builtin": "log:uri_userinfo", "stage": 0},
            {
                "kind": "segment",
                "name": "fs_path",
                "stage": 1,
                "segments": [
                    {"kind": "literal", "value": "/"},
                    {"kind": "delimited", "delim": "/", "charset": "path_seg"},
                ],
                "left_boundary": {"exclude": {"chars": ":/"}},
                "right_boundary": "none",
            },
        ]
    )
    text = "https://user:pass@host/var/app/file.py"
    assert redactor.scrub(text) == "https://user:***@host***"
    spans = redactor.scrub_report(text)["spans"]
    assert [(span["rule"], span["start"], span["end"]) for span in spans] == [
        ("userinfo", 13, 17),
        ("fs_path", 22, 38),
    ]


@pytest.mark.parametrize("text", ["abSECRETzz", "abSECRET"], ids=["interior", "at-eof"])
def test_report_span_ending_before_an_earlier_drop_excludes_the_dropped_bytes(text: str) -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "drop_secret",
                "segments": [{"kind": "literal", "value": "SECRET"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.drop(),
                "stage": 0,
            },
            {
                "kind": "segment",
                "name": "prefix",
                "segments": [{"kind": "literal", "value": "ab"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.literal("<x>"),
                "stage": 1,
            },
        ]
    )

    expected = [
        {"start": 0, "end": 2, "rule": "prefix", "label": "prefix"},
        {"start": 2, "end": 8, "rule": "drop_secret", "label": "drop_secret"},
    ]
    assert redactor.scrub_report(text)["spans"] == expected
    assert redactor.find_spans(text) == expected


def test_a_later_span_inside_an_earlier_replacement_keeps_its_source_span() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "outer",
                [tors.Seg.literal("abc")],
                left_boundary="none",
                right_boundary="none",
                replace="XYZ",
                stage=0,
            ),
            tors.Rule.segment(
                "inner",
                [tors.Seg.literal("Y")],
                left_boundary="none",
                right_boundary="none",
                stage=1,
            ),
        ]
    )

    assert redactor.scrub("abc") == "X***Z"
    expected = [
        {"start": 0, "end": 3, "rule": "outer", "label": "outer"},
        {"start": 0, "end": 3, "rule": "inner", "label": "inner"},
    ]
    assert redactor.find_spans("abc") == expected
    assert redactor.scrub_report("abc")["spans"] == expected


def test_a_later_span_ending_before_a_drop_does_not_absorb_it() -> None:
    def literal(name: str, value: str, replacement: str, stage: int) -> dict[str, object]:
        return {
            "kind": "segment",
            "name": name,
            "segments": [{"kind": "literal", "value": value}],
            "left_boundary": "none",
            "right_boundary": "none",
            "replace": replacement,
            "stage": stage,
        }

    redactor = tors.CompiledRedactor(
        [
            literal("drop_a", "a", "", 0),
            literal("replace_y", "y", "Y", 1),
            literal("replace_x", "x", "X", 2),
        ]
    )
    expected = [
        {"start": 0, "end": 1, "rule": "replace_x", "label": "replace_x"},
        {"start": 1, "end": 2, "rule": "drop_a", "label": "drop_a"},
        {"start": 2, "end": 3, "rule": "replace_y", "label": "replace_y"},
    ]

    assert redactor.scrub("xay") == "XY"
    assert redactor.find_spans("xay") == expected
    assert redactor.scrub_report("xay")["spans"] == expected

    # Adjacent replacements leave an EMPTY copied range between them. The
    # dropped `a`'s zero-width provenance must survive that range too.
    adjacent = tors.CompiledRedactor(
        [
            literal("drop_a", "a", "", 0),
            literal("keep_x", "x", "x", 1),
            literal("replace_y", "y", "Y", 1),
            literal("replace_x", "x", "X", 2),
        ]
    )
    adjacent_expected = [
        {"start": 0, "end": 1, "rule": "keep_x", "label": "keep_x"},
        {"start": 0, "end": 1, "rule": "replace_x", "label": "replace_x"},
        *expected[1:],
    ]
    assert adjacent.scrub("xay") == "XY"
    assert adjacent.find_spans("xay") == adjacent_expected
    assert adjacent.scrub_report("xay")["spans"] == adjacent_expected


def test_nested_replacement_provenance_never_reports_an_empty_span() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "grow",
                [tors.Seg.literal("a")],
                left_boundary="none",
                right_boundary="none",
                replace="aba",
                stage=0,
            ),
            tors.Rule.segment(
                "drop_a",
                [tors.Seg.literal("a")],
                left_boundary="none",
                right_boundary="none",
                replace=tors.Replace.drop(),
                stage=1,
            ),
            tors.Rule.segment(
                "drop_b",
                [tors.Seg.literal("b")],
                left_boundary="none",
                right_boundary="none",
                replace=tors.Replace.drop(),
                stage=2,
            ),
        ]
    )

    report = redactor.scrub_report("aa")
    assert report["text"] == ""
    assert report["spans"] == [
        {"start": 0, "end": 1, "rule": "grow", "label": "grow"},
        {"start": 0, "end": 1, "rule": "drop_a", "label": "drop_a"},
        {"start": 0, "end": 1, "rule": "drop_a", "label": "drop_a"},
        {"start": 0, "end": 1, "rule": "drop_b", "label": "drop_b"},
        {"start": 1, "end": 2, "rule": "grow", "label": "grow"},
        {"start": 1, "end": 2, "rule": "drop_a", "label": "drop_a"},
        {"start": 1, "end": 2, "rule": "drop_a", "label": "drop_a"},
        {"start": 1, "end": 2, "rule": "drop_b", "label": "drop_b"},
    ]
    assert all(span["start"] < span["end"] for span in report["spans"])


def test_scrub_folded_default_mode_folds_nfkc_onto_the_original() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}]
    )
    # Fullwidth `ｓｋ－` becomes `sk-` only after NFKC; the original span is
    # what gets redacted.
    assert redactor.scrub_folded("ｓｋ－abc12345") == "***"
    assert redactor.scrub_folded("nothing here") == "nothing here"


def test_scrub_folded_detects_through_invisibles_and_splices_the_original() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "cennan_pat",
                "prefixes": ["w-", "wa-"],
                "tail_charset": "token_dot",
                "min_tail": 32,
            },
            {
                "kind": "prefix",
                "name": "cennan_minted",
                "prefixes": ["cn-"],
                "tail_charset": "token_dot",
                "min_tail": 56,
            },
        ]
    )
    pat = "w-\u200b" + "a" * 32
    assert redactor.scrub_folded(pat, mode="ascii_printable") == "***"
    minted = "cn-123456\u2014789012." + "b" * 43
    assert redactor.scrub_folded(minted, mode="ascii_printable") == "***"
    # Nothing to fold (pure ASCII identity path) reuses the plain pipeline.
    assert redactor.scrub_folded("plain text", mode="ascii_printable") == "plain text"
    # A non-identity fold with no candidate also returns the original object.
    harmless = "nothing \u200bhere"
    assert redactor.scrub_folded(harmless, mode="ascii_printable") is harmless
    with pytest.raises(ValueError, match="mode"):
        redactor.scrub_folded("x", mode="nope")
    with pytest.raises(ValueError, match="fold_fullstop"):
        redactor.scrub_folded("x", mode="ascii_printable", fold_fullstop=True)


def test_scrub_folded_and_contains_folded_nfkc_default_ignorable_preserves_whitespace() -> None:
    card = tors.CompiledRedactor([tors.Rule.builtin("card", "pii:credit_card")])
    # U+2063 (INVISIBLE SEPARATOR) is a Default_Ignorable_Code_Point outside
    # `minimal`: `nfkc_default_ignorable` strips it and catches the card.
    split = "4111\u20631111\u20631111\u20631111"
    assert card.contains(split) is False
    assert card.contains_folded(split, mode="nfkc_invisible") is False
    assert card.contains_folded(split, mode="nfkc_default_ignorable") is True
    assert card.scrub_folded(split, mode="nfkc_default_ignorable") == "***"

    # Unlike `nfkc_renderless`, `nfkc_default_ignorable` preserves spaces and
    # newlines so separate numbers on adjacent lines are not glued together.
    multiline_spaces = "4111 1111 1111\n1111"
    assert card.contains_folded(multiline_spaces, mode="nfkc_default_ignorable") is False
    assert card.scrub_folded(multiline_spaces, mode="nfkc_default_ignorable") is multiline_spaces
    assert card.contains_folded(multiline_spaces, mode="nfkc_renderless") is True

    multiline_newlines = "4111\n1111\n1111\n1111"
    assert card.contains_folded(multiline_newlines, mode="nfkc_default_ignorable") is False
    assert (
        card.scrub_folded(multiline_newlines, mode="nfkc_default_ignorable") is multiline_newlines
    )
    assert card.contains_folded(multiline_newlines, mode="nfkc_renderless") is True


def test_scrub_folded_nfkc_renderless_reveals_renderless_and_turkish_evasions() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}]
    )
    # A Hangul filler splits the tail: the raw scan and nfkc_invisible both
    # keep it, and the combined mode drops it before detection.
    filler = "sk-\u3164abc12345"
    assert redactor.scrub(filler) == filler
    assert redactor.scrub_folded(filler, mode="nfkc_invisible") == filler
    assert redactor.scrub_folded(filler, mode="nfkc_renderless") == "***"
    # The Turkish I spellings split the tail below min_tail until the
    # combined mode folds them onto ASCII `i`.
    for turkish in ("sk-ab\u0130cdef", "sk-ab\u0131cdef"):
        assert redactor.scrub_folded(turkish, mode="nfkc_invisible") == turkish
        assert redactor.scrub_folded(turkish, mode="nfkc_renderless") == "***"
    # A fold with no candidate still returns the original object.
    harmless = "nothing \u3164here"
    assert redactor.scrub_folded(harmless, mode="nfkc_renderless") is harmless


def test_contains_folded_answers_the_folded_fire_predicate() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4, replace=tors.Replace.drop())]
    )
    token = "sk-\u200babc12345"
    # The raw scan cannot see through the zero-width space; one fold can.
    assert redactor.contains(token) is False
    assert redactor.contains_folded(token, mode="ascii_printable") is True
    # The predicate, not a text difference: a replacement that reproduces the
    # match leaves `scrub_folded`'s output unchanged while the rule fires.
    echo = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "sk", ["sk-"], min_tail=4, replace=tors.Replace.literal("sk-abc12345")
            )
        ]
    )
    assert echo.scrub_folded("sk-abc12345") == "sk-abc12345"
    assert echo.contains_folded("sk-abc12345") is True

    # The non-identity lane is a fire predicate too: folding reveals the
    # candidate, and the replacement reproduces the original evasive source.
    # Comparing output with input would wrongly answer False here.
    evasive = "sk-\u200babc12345"
    evasive_echo = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4, replace=tors.Replace.literal(evasive))]
    )
    assert evasive_echo.scrub_folded(evasive, mode="ascii_printable") is evasive
    assert evasive_echo.contains_folded(evasive, mode="ascii_printable") is True

    # The identity-fold lane answers exactly `contains`.
    assert redactor.contains_folded("x sk-abc12345 y") is True
    assert redactor.contains_folded("x y") is False


def test_folded_scan_entry_points_share_the_fold_argument_contract() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.prefix("sk", ["sk-"], min_tail=4)])
    entry_points = [
        redactor.scrub_folded,
        redactor.contains_folded,
        redactor.find_spans_folded,
    ]
    # The refusal type and text are shared, not merely the same exception
    # family: every public folded entry point observes one argument contract.
    for text, kwargs, kind in [
        ("x", {"mode": "nope"}, "refused"),
        ("x", {"mode": "ascii_printable", "fold_fullstop": True}, "refused"),
        ("sk-abc12345", {"max_chars": 4}, "char_limit_exceeded"),
    ]:
        messages = []
        for entry_point in entry_points:
            with pytest.raises(ValueError) as error:
                entry_point(text, **kwargs)
            messages.append(str(error.value))
            assert getattr(error.value, "kind", None) == kind, (kwargs, kind)
        assert len(set(messages)) == 1, (text, kwargs, messages)


def test_contains_folded_nfkc_renderless_reveals_renderless_and_turkish_evasions() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}]
    )
    filler = "sk-\u3164abc12345"
    assert redactor.contains_folded(filler, mode="nfkc_invisible") is False
    assert redactor.contains_folded(filler, mode="nfkc_renderless") is True
    for turkish in ("sk-ab\u0130cdef", "sk-ab\u0131cdef"):
        assert redactor.contains_folded(turkish, mode="nfkc_invisible") is False
        assert redactor.contains_folded(turkish, mode="nfkc_renderless") is True
    # The default mode is `nfkc_invisible`: fullwidth `ｓｋ－` folds to `sk-`.
    assert redactor.contains_folded("ｓｋ－abc12345") is True


def test_folded_scan_is_monotonic_when_folding_drops_token_boundaries() -> None:
    """Folding must never miss a secret that raw `contains`/`scrub` detects."""
    jwt_redactor = tors.CompiledRedactor([tors.Rule.builtin("jwt_tokens", "log:jwt_tokens")])
    aws_redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("aws_access_key", "secret:aws_access_key")]
    )
    gh_redactor = tors.CompiledRedactor([tors.Rule.builtin("github_token", "secret:github_token")])

    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0." + "A" * 43
    gh = "ghp_" + "a" * 36

    cases = [
        (jwt_redactor, "x\t" + jwt, "x\t***"),
        (aws_redactor, "label\nAKIAIOSFODNN7EXAMPLE", "label\n***"),
        (gh_redactor, "foo\u00a0" + gh, "foo\u00a0***"),
        (jwt_redactor, "user\r\n" + jwt, "user\r\n***"),
        (jwt_redactor, "x\u200b" + jwt, "x\u200b***"),
        (jwt_redactor, "™" + jwt, "™***"),
    ]
    for redactor, text, expected_raw in cases:
        assert redactor.contains(text) is True
        assert redactor.scrub(text) == expected_raw
        for mode in _FOLD_MODES:
            assert redactor.contains_folded(text, mode=mode) is True, (text, mode)
            scrubbed = redactor.scrub_folded(text, mode=mode)
            assert scrubbed != text, (text, mode)
            assert "***" in scrubbed, (text, mode)
    assert jwt_redactor.scrub_folded("x\t" + jwt, mode="nfkc_renderless") == "x\t***"

    # Both secrets in one call: the raw lane keeps the tab-separated first one
    # while the fold reveals the tab-split second one.
    sk_redactor = tors.CompiledRedactor([tors.Rule.prefix("sk", ["sk-"], min_tail=4)])
    combined = "x\tsk-abc12345 sk-\tabc12345"
    assert sk_redactor.scrub(combined) == "x\t*** sk-\tabc12345"
    assert sk_redactor.scrub_folded(combined, mode="renderless") == "x\t*** ***"


# Every fold mode `scrub_folded`/`contains_folded` accept. A token split by
# an evasion is revealed only by the modes that drop or fold that scalar, so
# the pair of answers is the mode's whole contract.
_FOLD_MODES = (
    "minimal",
    "default_ignorable",
    "renderless",
    "ascii_printable",
    "nfkc_invisible",
    "nfkc_default_ignorable",
    "nfkc_renderless",
)

# Whether the `sk-` + six-character-tail rule fires under each mode. The
# modes that keep the evasive scalar split the token and miss it; the modes
# that drop or fold it reveal the whole token.
_FOLDED_AGREEMENT = [
    pytest.param(
        "sk-\ud800abc12345",
        {
            "minimal": False,
            "default_ignorable": False,
            "renderless": True,
            "ascii_printable": True,
            "nfkc_invisible": False,
            "nfkc_default_ignorable": False,
            "nfkc_renderless": True,
        },
        id="lone-surrogate",
    ),
    pytest.param(
        "sk-\ud800\udc00abc12345",
        {
            "minimal": False,
            "default_ignorable": False,
            "renderless": True,
            "ascii_printable": True,
            "nfkc_invisible": False,
            "nfkc_default_ignorable": False,
            "nfkc_renderless": True,
        },
        id="adjacent-surrogate-pair",
    ),
    pytest.param(
        "sk-\u3164abc12345",
        {
            "minimal": False,
            "default_ignorable": True,
            "renderless": True,
            "ascii_printable": True,
            "nfkc_invisible": False,
            "nfkc_default_ignorable": True,
            "nfkc_renderless": True,
        },
        id="hangul-filler",
    ),
    pytest.param(
        "sk-\u2800abc12345",
        {
            "minimal": False,
            "default_ignorable": False,
            "renderless": True,
            "ascii_printable": True,
            "nfkc_invisible": False,
            "nfkc_default_ignorable": False,
            "nfkc_renderless": True,
        },
        id="blank-filler",
    ),
    pytest.param(
        "sk-\x00abc12345",
        {
            "minimal": False,
            "default_ignorable": False,
            "renderless": True,
            "ascii_printable": True,
            "nfkc_invisible": False,
            "nfkc_default_ignorable": False,
            "nfkc_renderless": True,
        },
        id="nul-control",
    ),
    pytest.param(
        "sk-ab\u0130cdef12",
        {
            "minimal": False,
            "default_ignorable": False,
            "renderless": False,
            "ascii_printable": True,
            "nfkc_invisible": False,
            "nfkc_default_ignorable": False,
            "nfkc_renderless": True,
        },
        id="turkish-dotted-i",
    ),
    pytest.param(
        "sk-ab\u0131cdef12",
        {
            "minimal": False,
            "default_ignorable": False,
            "renderless": False,
            "ascii_printable": True,
            "nfkc_invisible": False,
            "nfkc_default_ignorable": False,
            "nfkc_renderless": True,
        },
        id="turkish-dotless-i",
    ),
    pytest.param(
        "sk-abc12345",
        dict.fromkeys(_FOLD_MODES, True),
        id="identity-fold",
    ),
    pytest.param(
        "nothing here",
        dict.fromkeys(_FOLD_MODES, False),
        id="no-match",
    ),
]


@pytest.mark.parametrize("text, fires_by_mode", _FOLDED_AGREEMENT)
def test_folded_fire_scrub_and_labels_agree_in_every_fold_mode(
    text: str, fires_by_mode: dict[str, bool]
) -> None:
    """The predicate, splice, and classification answer the same question.

    The no-rule redactor's ``scrub_folded`` is the independent no-splice
    reference (it returns the argument, or its 1:1 neutralization on the
    surrogate lane), so an output difference from the real redactor can only
    be a splice. The label oracle is the unresolved two-lane span report."""
    redactor = tors.CompiledRedactor([tors.Rule.prefix("sk", ["sk-"], min_tail=6)])
    no_rules = tors.CompiledRedactor([])
    for mode in _FOLD_MODES:
        unchanged = no_rules.scrub_folded(text, mode=mode)
        fires = redactor.contains_folded(text, mode=mode)
        assert fires is fires_by_mode[mode], mode
        scrubbed = redactor.scrub_folded(text, mode=mode)
        assert (scrubbed != unchanged) is fires, mode
        labels = redactor.matched_labels_folded(text, mode=mode)
        expected = sorted(
            {
                span["label"]
                for span in redactor.find_spans_folded(
                    text, mode=mode, resolve_overlaps=False
                )
            }
        )
        assert labels == expected, mode
        assert bool(labels) is fires, mode
        if fires:
            # The whole input is the credential, so the splice is its replacement.
            assert scrubbed == "***", mode


def test_contains_folded_and_scrub_folded_agree_on_a_validator_rejection() -> None:
    """A validator that rejects the capture answers ``False`` in every mode,
    exactly as ``scrub_folded`` leaves the text unspliced."""
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=6, validator="has_digit")]
    )
    for mode in _FOLD_MODES:
        assert redactor.contains_folded("sk-abcdefgh", mode=mode) is False, mode
        assert redactor.scrub_folded("sk-abcdefgh", mode=mode) == "sk-abcdefgh", mode
        assert redactor.matched_labels_folded("sk-abcdefgh", mode=mode) == [], mode
        assert redactor.contains_folded("sk-abc12345", mode=mode) is True, mode
        assert redactor.scrub_folded("sk-abc12345", mode=mode) == "***", mode
        assert redactor.matched_labels_folded("sk-abc12345", mode=mode) == ["sk"], mode


def test_a_folded_scan_unfolds_onto_the_evasive_argument_span() -> None:
    """The documented fold → detect → unfold path on one assembled line.

    Surrogate units, blank fillers and a bidi control are spread through the
    source; ``nfkc_renderless`` removes them, the detector sees the contiguous
    credential, and ``unfold_spans`` lands the hit on the evasive argument
    span rather than on the folded text."""
    source = (
        "\ud800\udc00"
        + "user adm\u0130n"
        + "\u3164\u2800\u200b"
        + " AKIA"
        + "\u202e"
        + "IOSFODNN7EXAMPLE"
        + "\u3002\ud800"
    )
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("aws_access_key", ["AKIA"], min_tail=12, tail_charset="upper_alnum")]
    )
    folded = tors.fold_with_offsets(source, mode="nfkc_renderless")
    assert folded.text == "user admin AKIAIOSFODNN7EXAMPLE."

    # The raw scan cannot span the bidi control inside the split secret.
    assert redactor.contains(source) is False

    (folded_span,) = redactor.find_spans(folded.text)
    assert folded.text[folded_span["start"] : folded_span["end"]] == "AKIAIOSFODNN7EXAMPLE"
    (span,) = tors.unfold_spans(folded, [folded_span])
    assert (span["start"], span["end"]) == (16, 37)
    assert source[span["start"] : span["end"]] == "AKIA\u202eIOSFODNN7EXAMPLE"

    # The one-call spelling splices the same original span and returns valid
    # UTF-8: each lone surrogate is the boundary's 1:1 replacement, and every
    # non-secret evasion byte is left where the argument had it.
    assert (
        redactor.scrub_folded(source, mode="nfkc_renderless")
        == "\ufffd\ufffduser adm\u0130n\u3164\u2800\u200b ***\u3002\ufffd"
    )


def test_contains_folded_allowlists_the_unfolded_original() -> None:
    text = "ｓｋ－abc12345"

    # The ASCII spelling exempts the folded candidate, but not the original
    # fullwidth span. Filtering the folded bytes would wrongly suppress it.
    folded_allowance = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "sk",
                ["sk-"],
                min_tail=4,
                allow_exact=["sk-abc12345"],
                replace=tors.Replace.drop(),
            )
        ]
    )
    assert folded_allowance.scrub_folded(text) == ""
    assert folded_allowance.contains_folded(text) is True

    # Conversely, an allowance for the actual source span must survive the
    # fold; filtering the folded bytes would wrongly report a fire.
    original_allowance = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "sk",
                ["sk-"],
                min_tail=4,
                allow_exact=[text],
                replace=tors.Replace.drop(),
            )
        ]
    )
    assert original_allowance.scrub_folded(text) is text
    assert original_allowance.contains_folded(text) is False

    # The case-folding flag composes with that projection: an ASCII-folded
    # exemption never sees the evasion fold's output, because the allowlist
    # reads the original span and folds only its ASCII letters. The fullwidth
    # span is not an ASCII-folded `sk-abc12345`, so it stays redacted.
    folded_case_allowance = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "sk",
                ["sk-", "ｓｋ－"],
                min_tail=4,
                allow_exact=["SK-ABC12345"],
                allow_case_insensitive=True,
                replace=tors.Replace.drop(),
            )
        ]
    )
    assert folded_case_allowance.scrub_folded(text) == ""
    assert folded_case_allowance.contains_folded(text) is True
    # ...while the source spelling still exempts the pair with the flag on, so
    # the projection and the folding are independent, not alternatives.
    source_case_allowance = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "sk",
                ["sk-", "ｓｋ－"],
                min_tail=4,
                allow_exact=[text],
                allow_case_insensitive=True,
                replace=tors.Replace.drop(),
            )
        ]
    )
    assert source_case_allowance.scrub_folded(text) is text
    assert source_case_allowance.contains_folded(text) is False


def test_contains_folded_honours_fullstop_resolution() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "sk",
                ["sk-"],
                min_tail=4,
                tail_charset="token_dot",
                replace=tors.Replace.drop(),
            )
        ]
    )
    text = "sk-ab。cdef"

    assert redactor.contains_folded(text, mode="nfkc_invisible") is True
    assert redactor.contains_folded(text, mode="nfkc_invisible", fold_fullstop=True) is True
    assert redactor.contains_folded(text, mode="nfkc_invisible", fold_fullstop=False) is False


def test_contains_folded_validates_the_folded_capture() -> None:
    card = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "card",
                [tors.Seg.run("digits", min=16, max=16)],
                left_boundary="none",
                right_boundary="none",
                validator="luhn",
                replace=tors.Replace.drop(),
            )
        ]
    )
    # Superscript digits fold to a Luhn-valid ASCII run. The validator reads
    # the folded capture, so the rule fires and the ORIGINAL superscript span
    # is what gets spliced.
    superscript = "\u2074" + "\u00b9" * 15
    folded = tors.fold_with_offsets(superscript).text
    assert folded == "4" + "1" * 15
    assert card.scrub_folded(superscript) == ""
    assert card.contains_folded(superscript) is True
    (span,) = card.find_spans_folded(superscript)
    assert (span["start"], span["end"]) == (0, len(superscript))

    # The folded-invalid control: the same 16-digit shape with a wrong check
    # digit matches the rule but fails the validator on the folded bytes.
    invalid = "\u2074" + "\u00b9" * 14 + "\u00b2"
    assert card.scrub_folded(invalid) == invalid
    assert card.contains_folded(invalid) is False

    # Mode isolation: the table modes keep superscripts as non-ASCII scalars,
    # so the digit run never forms.
    for mode in ("minimal", "default_ignorable", "renderless"):
        assert card.contains_folded(superscript, mode=mode) is False, mode


def test_folded_lane_validators_match_a_card_split_by_invisibles() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "card",
                ["ACM-"],
                min_tail=16,
                tail_charset="digits",
                left_boundary="none",
                right_boundary="none",
                validator="luhn",
                replace=tors.Replace.mask_capture(),
            )
        ]
    )
    # A card split by three internal zero-width spaces and one with an adjacent
    # deletion gap right after the prefix: the raw lane cannot span the
    # invisible, the folded lane reads the rejoined card, and `mask_capture`
    # keeps the frame while masking the whole original tail.
    for text in (
        "ACM-4012\u200b8888\u200b8888\u200b1881",
        "ACM-\u200b4012888888881881",
    ):
        assert redactor.scrub(text) == text
        assert redactor.contains_folded(text, mode="nfkc_default_ignorable") is True
        assert redactor.scrub_folded(text, mode="nfkc_default_ignorable") == "ACM-***"
        for resolve_overlaps in (True, False):
            spans = redactor.find_spans_folded(
                text,
                mode="nfkc_default_ignorable",
                resolve_overlaps=resolve_overlaps,
            )
            assert [(span["start"], span["end"]) for span in spans] == [(0, len(text))], (
                text,
                resolve_overlaps,
            )


def test_folded_lanes_do_not_share_validator_memoization() -> None:
    # The raw and folded lanes hold different bytes at the same offsets. A
    # shared scan would replay the folded verdict for the raw capture and
    # report a raw span that no rule validated.
    sk = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "sk",
                ["sk-"],
                min_tail=1,
                max_tail=5,
                tail_charset="non_ws_delim",
                validator="has_digit",
            )
        ]
    )
    text = "sk-a\u200ba111"
    spans = sk.find_spans_folded(text, mode="minimal", resolve_overlaps=False)
    assert [(span["start"], span["end"]) for span in spans] == [(0, len(text))]

    acm = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "acm",
                ["ACM-"],
                min_tail=1,
                max_tail=16,
                tail_charset="non_ws_delim",
                left_boundary="token",
                right_boundary="none",
                validator="has_digit",
            )
        ]
    )
    text = "ACM-\uff11\uff12\uff13\uff14abcdefghijkl"
    spans = acm.find_spans_folded(text, mode="nfkc_invisible", resolve_overlaps=False)
    assert [(span["start"], span["end"]) for span in spans] == [(0, len(text))]


def test_an_allowlisted_region_outranks_a_nested_valid_card() -> None:
    def card(allow_prefixes: tuple[str, ...]) -> tors.CompiledRedactor:
        return tors.CompiledRedactor(
            [
                tors.Rule.kv(
                    "card",
                    ["password"],
                    key_match="substring",
                    anchors=[],
                    quote_modes=["unquoted"],
                    allow_prefixes=allow_prefixes,
                    validator="luhn",
                    replace=tors.Replace.mask_capture(),
                )
            ]
        )

    # A zero-width space hides the key from the raw lane and a fullwidth `=`
    # hides the nested pair, so only the folded lane sees either.
    text = "pass\u200bword=vault:password\uff1d378282246310005"
    exempt = card(("vault:",))
    assert exempt.contains(text) is False
    assert exempt.scrub_folded(text, mode="nfkc_default_ignorable") == text
    assert exempt.contains_folded(text, mode="nfkc_default_ignorable") is False
    unresolved = exempt.find_spans_folded(
        text, mode="nfkc_default_ignorable", resolve_overlaps=False
    )
    assert unresolved == []

    # Removing the allowlist reveals the nested card.
    revealed = card(())
    assert revealed.contains_folded(text, mode="nfkc_default_ignorable") is True
    assert (
        revealed.scrub_folded(text, mode="nfkc_default_ignorable")
        == "pass\u200bword=vault:password\uff1d***"
    )


def test_a_folded_rejection_never_hides_a_raw_survivor() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "card",
                ["ACM-"],
                min_tail=16,
                tail_charset="digits",
                left_boundary="none",
                right_boundary="none",
                validator="luhn",
                replace=tors.Replace.mask_capture(),
            )
        ]
    )
    # The raw lane accepts the 16 ASCII digits. The folded lane sees the
    # trailing fullwidth digit as a 17th digit and rejects, and the union must
    # still redact the raw span.
    text = "ACM-4111888888881881\uff11"
    assert redactor.contains(text) is True
    assert redactor.contains_folded(text, mode="nfkc_invisible") is True
    assert redactor.scrub_folded(text, mode="nfkc_invisible") == "ACM-***\uff11"


@pytest.mark.parametrize(
    "mode",
    [
        "ascii_printable",
        "renderless",
        "minimal",
        "default_ignorable",
        "nfkc_invisible",
        "nfkc_default_ignorable",
        "nfkc_renderless",
    ],
)
@pytest.mark.parametrize(
    "text",
    [
        "sk-abc12345",
        "sk-\u200babc12345",
        "sk-\u2063abc12345",
        "sk-\u3164abc12345",
        "sk-ab\u0130cdef",
        "sk-ab\u0131cdef",
        "ｓｋ－abc12345",
        "nothing \u200bhere",
        "sk-ab",
        "",
    ],
)
def test_contains_folded_agrees_with_scrub_folded(mode: str, text: str) -> None:
    """The predicate is exactly `scrub_folded` firing, observed through a
    `Drop` replacement (any fire deletes the match, so it is a text change)."""
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4, replace=tors.Replace.drop())]
    )

    assert redactor.contains_folded(text, mode=mode) is (
        redactor.scrub_folded(text, mode=mode) != text
    )


def test_folded_kv_capture_preserves_the_original_quoted_frame() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.kv("password", ["password"], anchors=[], quote_modes=["single"])]
    )
    text = "password='sec\u200bret'"

    assert redactor.scrub_folded(text, mode="ascii_printable") == "password='***'"


def _splice(text: str, spans: list[tors.RedactorSpan], replacement: str = "***") -> str:
    """An independent reference splice: every span replaced in place."""
    out: list[str] = []
    cursor = 0
    for span in spans:
        out.append(text[cursor : span["start"]])
        out.append(replacement)
        cursor = span["end"]
    out.append(text[cursor:])
    return "".join(out)


def test_find_spans_folded_reports_the_spans_scrub_folded_replaces() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.prefix("sk", ["sk-"], min_tail=4)])
    # The raw lane cannot span the zero-width space; the folded lane can, and
    # its span covers the evasive source scalar the fold dropped.
    evasive = "sk-\u200babc12345"
    assert redactor.contains(evasive) is False
    assert redactor.find_spans_folded(evasive, mode="ascii_printable") == [
        {"start": 0, "end": len(evasive), "rule": "sk", "label": "sk"}
    ]
    assert redactor.scrub_folded(evasive, mode="ascii_printable") == "***"
    # An identity fold reports exactly what the raw report does.
    raw = "x sk-abc12345"
    assert redactor.find_spans_folded(raw, mode="ascii_printable") == redactor.find_spans(raw)
    assert redactor.find_spans_folded(raw, mode="ascii_printable") == [
        {"start": 2, "end": 13, "rule": "sk", "label": "sk"}
    ]


def test_find_spans_folded_reports_resolved_unions_and_unresolved_candidates() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "outer",
                [tors.Seg.literal("abcdefghij")],
                left_boundary="none",
                right_boundary="none",
                priority=10,
            ),
            tors.Rule.segment(
                "inner",
                [tors.Seg.literal("fghijklmno")],
                left_boundary="none",
                right_boundary="none",
            ),
        ]
    )
    text = "abcdefghijklmno\u200b!"
    # Resolved: the fail-closed union, reported once under the winning rule.
    assert redactor.find_spans_folded(text, mode="ascii_printable") == [
        {"start": 0, "end": 16, "rule": "outer", "label": "outer"}
    ]
    # Unresolved: every lane's surviving candidate, in input coordinates. The
    # shared `(0, 10)` is reported once (both lanes project it), while the
    # two `inner` spellings both survive: the folded lane's span covers the
    # scalar its fold dropped, so neither is a duplicate of the raw one.
    assert redactor.find_spans_folded(text, mode="ascii_printable", resolve_overlaps=False) == [
        {"start": 0, "end": 10, "rule": "outer", "label": "outer"},
        {"start": 5, "end": 16, "rule": "inner", "label": "inner"},
        {"start": 5, "end": 15, "rule": "inner", "label": "inner"},
    ]


@pytest.mark.parametrize("mode", _FOLD_MODES)
def test_find_spans_folded_agrees_with_scrub_folded(mode: str) -> None:
    """The report is the splice's own spans: replacing every reported span
    with the rule's replacement reproduces ``scrub_folded``'s output, and a
    report is non-empty exactly when the folded scans fire."""
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4, replace=tors.Replace.literal("***"))]
    )
    for text in [
        "sk-abc12345 and sk-def67890",
        "sk-\u200babc12345 tail",
        "ｓｋ－abc12345",
        "sk-ab\u0130cdef",
        "nothing \u200bhere",
        "",
    ]:
        spans = redactor.find_spans_folded(text, mode=mode)
        assert bool(spans) is redactor.contains_folded(text, mode=mode), (mode, text)
        assert _splice(text, spans) == redactor.scrub_folded(text, mode=mode), (mode, text)
        for span in spans:
            assert 0 <= span["start"] < span["end"] <= len(text), (mode, text)
            assert (span["rule"], span["label"]) == ("sk", "sk"), (mode, text)


def test_find_spans_folded_defaults_to_the_nfkc_invisible_mode() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4, tail_charset="token_dot")]
    )
    fullwidth = "ｓｋ－abc12345"
    assert redactor.find_spans_folded(fullwidth) == [
        {"start": 0, "end": len(fullwidth), "rule": "sk", "label": "sk"}
    ]
    assert redactor.find_spans_folded(fullwidth, mode="ascii_printable") == []
    # `fold_fullstop` follows the mode's own default unless it is given.
    fullstop = "sk-ab。cdef"
    assert redactor.find_spans_folded(fullstop) == [
        {"start": 0, "end": len(fullstop), "rule": "sk", "label": "sk"}
    ]
    assert redactor.find_spans_folded(fullstop, fold_fullstop=False) == []


# --- fail-closed invariants ------------------------------------------------


def test_an_allowlisted_high_priority_candidate_cannot_hide_a_secret() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "outer",
                "priority": 10,
                "prefixes": ["aa-"],
                "min_tail": 4,
                "allow_prefixes": ["aa-AAAA"],
                "replace": tors.Replace.literal("[outer]"),
            },
            {
                "kind": "prefix",
                "name": "inner",
                "prefixes": ["secret"],
                "min_tail": 5,
                "left_boundary": "word",
            },
        ]
    )
    assert redactor.scrub("aa-AAAA-secret12345") == "aa-AAAA-***"


def test_a_validator_rejected_high_priority_candidate_cannot_hide_a_secret() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "outer",
                "priority": 10,
                "prefixes": ["abcdefgh-"],
                "min_tail": 4,
                "validator": "luhn",
                "replace": tors.Replace.literal("[outer]"),
            },
            {
                "kind": "prefix",
                "name": "inner",
                "prefixes": ["secret"],
                "min_tail": 3,
                "left_boundary": "word",
            },
        ]
    )
    assert redactor.scrub("abcdefgh-secret123") == "abcdefgh-***"


def test_partial_overlap_merges_into_a_fail_closed_union() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "outer",
                "priority": 10,
                "segments": [{"kind": "literal", "value": "abcdefghij"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.literal("<A>"),
            },
            {
                "kind": "segment",
                "name": "inner",
                "segments": [{"kind": "literal", "value": "fghijklmno"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.literal("<B>"),
            },
        ]
    )
    # The union [0..15) is redacted whole, with the higher-priority rule's
    # metadata and a single count entry.
    assert redactor.scrub("abcdefghijklmno!") == "<A>!"
    assert redactor.scrub_report("abcdefghijklmno!")["counts"] == {"outer": 1}


def test_same_rule_segment_partial_overlap_does_not_leave_a_tail() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "marker",
                [tors.Seg.literal("aba")],
                left_boundary="none",
                right_boundary="none",
            )
        ]
    )

    # The matches at [0, 3) and [2, 5) are both survivors. Spending the
    # first match during enumeration hides the second and exposes its tail.
    assert redactor.scrub("ababa") == "***"
    assert redactor.find_spans("ababa") == [
        {"start": 0, "end": 5, "rule": "marker", "label": "marker"}
    ]
    # The folded lane shares the enumeration and maps the union back to the
    # original fullwidth scalar rather than leaving its tail folded away.
    assert redactor.scrub_folded("abａba") == "***"


def test_same_rule_kv_partial_overlap_does_not_leave_a_quoted_tail() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "creds",
                ["password"],
                key_match="substring",
                anchors=[],
                quote_modes=["unquoted", "double"],
            )
        ]
    )
    text = 'password=x:password="secret"'

    # The outer unquoted value ends at the inner value's opening quote. The
    # nested double-quoted pair starts inside that match but ends after it;
    # consuming the outer pair would leave the quoted secret in the output.
    assert redactor.scrub(text) == "***"
    assert redactor.find_spans(text) == [
        {"start": 0, "end": len(text), "rule": "creds", "label": "creds"}
    ]
    assert redactor.scrub_folded('password=x:password＝"secret"') == "***"


def test_token_replacement_digests_the_whole_merged_union() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "outer",
                "priority": 10,
                "segments": [{"kind": "literal", "value": "abcdefghij"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.token(),
            },
            {
                "kind": "segment",
                "name": "inner",
                "segments": [{"kind": "literal", "value": "fghijklmno"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
        ]
    )
    assert redactor.scrub("abcdefghijklmno!") == f"~{digest(DEFAULT_SALT, 'abcdefghijklmno')}!"


@pytest.mark.parametrize("replace", [tors.Replace.literal("<redacted>"), tors.Replace.token()])
def test_an_expanded_capture_union_never_preserves_the_other_secrets_tail(
    replace: dict[str, object],
) -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "kv",
                "name": "password",
                "keys": ["password"],
                "priority": 10,
                "replace": replace,
            },
            {
                "kind": "segment",
                "name": "overlapping_secret",
                "segments": [{"kind": "literal", "value": "cdef&next"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
        ]
    )

    # The KV candidate owns `password=abcdef`; the second secret overlaps at
    # `c` and extends through `&next`. Preserving only the KV capture would
    # leak `&next`, so an expanded union must be replaced as a whole.
    expected = (
        f"~{digest(DEFAULT_SALT, 'password=abcdef&next')}"
        if replace["mode"] == "token"
        else "<redacted>"
    )
    assert redactor.scrub("password=abcdef&next") == expected


def test_an_expanded_mask_capture_falls_back_to_the_whole_union() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "outer",
                "priority": 10,
                "segments": [
                    {"kind": "literal", "value": "abcdef"},
                    {"kind": "run", "charset": "alpha", "min": 4, "max": 4, "maximal": False,
                     "capture": True},
                ],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.mask_capture("<mask>"),
            },
            {
                "kind": "segment",
                "name": "inner",
                "segments": [{"kind": "literal", "value": "ghijklmno"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
        ]
    )
    # Unexpanded: the captured tail is masked, the frame survives.
    assert redactor.scrub("abcdefghij!") == "abcdef<mask>!"
    # Expanded: the union [0..15) grows past `outer`'s own bounds, so the
    # whole union is masked — never the frame of a span it no longer owns.
    assert redactor.scrub("abcdefghijklmno!") == "<mask>!"


def test_same_value_context_alternatives_preserve_json_frames() -> None:
    array_chars = (
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789=;/ _.-"
    )

    def array_context(name: str, priority: int, peel: bool) -> dict[str, object]:
        value_segments: list[dict[str, object]] = [
            {"kind": "literal", "value": ' ["'},
            {
                "kind": "repeat",
                "item": {
                    "kind": "run",
                    "charset": {"chars": array_chars},
                    "min": 1,
                    "maximal": True,
                },
                "min": 1,
                "max": 16,
                "sep": '", "',
            },
            {"kind": "literal", "value": '"]'},
        ]
        if peel:
            value_segments.append(
                {"kind": "run", "charset": "non_ws_delim", "min": 1, "max": 1}
            )
        return {
            "kind": "context",
            "name": name,
            "priority": priority,
            "phrases": ['set-cookie"', 'x-api-key"'],
            "value_segments": value_segments,
            "sep_chars": ":",
            "max_sep_bytes": 1,
            "left_boundary": "word",
            "right_boundary": "word",
            "redact_target": "value",
            "replace": tors.Replace.literal(' "***"'),
        }

    rules = [array_context("full_array", 4, False), array_context("prefix_peel", 3, True)]
    redactor = tors.CompiledRedactor(rules)
    two_rounds = tors.CompiledRedactor(rules, max_rounds=2)
    cases = [
        (
            '{"set-cookie": ["session=abc; Path=/"]}',
            '{"set-cookie": "***"}',
            [{"start": 2, "end": 38, "rule": "full_array", "label": "full_array"}],
            [
                {"start": 2, "end": 38, "rule": "full_array", "label": "full_array"},
                {"start": 2, "end": 39, "rule": "prefix_peel", "label": "prefix_peel"},
            ],
        ),
        (
            '{"headers": {"x-api-key": ["k1", "k2"]}, "status": 200}',
            '{"headers": {"x-api-key": "***"}, "status": 200}',
            [{"start": 14, "end": 38, "rule": "full_array", "label": "full_array"}],
            [
                {"start": 14, "end": 38, "rule": "full_array", "label": "full_array"},
                {"start": 14, "end": 39, "rule": "prefix_peel", "label": "prefix_peel"},
            ],
        ),
    ]
    for text, expected, resolved, unresolved in cases:
        assert redactor.scrub(text) == expected
        report = redactor.scrub_report(text)
        assert report["text"] == expected
        assert report["counts"] == {"full_array": 1}
        assert report["spans"] == resolved
        assert redactor.find_spans(text) == resolved
        assert redactor.find_spans(text, resolve_overlaps=False) == unresolved
        assert redactor.contains(text) is True
        assert redactor.matched_labels(text) == ["full_array", "prefix_peel"]
        assert redactor.scrub_folded(text, mode="ascii_printable") == expected
        assert redactor.find_spans_folded(text, mode="ascii_printable") == resolved
        assert two_rounds.scrub(text) == expected
        assert two_rounds.scrub(expected) is expected


def test_scrub_folded_preserves_stage_semantics_when_the_fold_is_not_identity() -> None:
    rules = [
        {
            "kind": "prefix",
            "name": "first",
            "prefixes": ["sk-"],
            "min_tail": 4,
            "replace": tors.Replace.literal("<one>"),
            "stage": 0,
        },
        {
            "kind": "segment",
            "name": "second",
            "segments": [{"kind": "literal", "value": "<one>"}],
            "left_boundary": "none",
            "right_boundary": "none",
            "replace": tors.Replace.literal("<two>"),
            "stage": 1,
        },
    ]
    redactor = tors.CompiledRedactor(rules)

    assert redactor.scrub_folded("sk-abc12345") == "<two>"
    # An unrelated non-ASCII scalar makes the fold non-identity; it must not
    # disable the second stage for the same secret.
    assert redactor.scrub_folded("sk-abc12345 é", mode="ascii_printable") == "<two> é"


def test_scrub_folded_folds_a_later_stage_input_created_by_a_replacement() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "plant",
                "segments": [{"kind": "literal", "value": "plant"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.literal("sk-\u200babc12345"),
            },
            {
                "kind": "prefix",
                "name": "secret",
                "prefixes": ["sk-"],
                "min_tail": 4,
                "stage": 1,
            },
        ]
    )

    # The argument's ASCII identity fold says nothing about the stage-1 input:
    # stage 0's replacement introduces the zero-width space that stage 1 must
    # fold away before looking for the secret.
    assert redactor.scrub_folded("plant", mode="ascii_printable") == "***"


def test_scrub_folded_empty_capture_after_nfkc_expansion_stays_well_formed() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "empty-value",
                "segments": [
                    {"kind": "literal", "value": "id:"},
                    {"kind": "run", "charset": "non_ws_delim", "min": 1},
                    {"kind": "run", "charset": "digits", "min": 0, "capture": True},
                ],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.mask_capture(),
            }
        ]
    )
    text = "id:\ufdfa\u200b"

    # U+FDFA expands to 18 folded scalars and the trailing zero-width space
    # is dropped. The empty capture must map to ONE original boundary, not
    # clamp its start past its end and drop original bytes. The raw scan of
    # this text matches a longer span of the same rule, so its capture wins and
    # the folded answer stays identical to `scrub`'s.
    assert redactor.scrub_folded(text) == "id:\ufdfa\u200b***"
    assert redactor.scrub_folded(text) == redactor.scrub(text)

    # Splitting the keyword with an invisible scalar leaves only the folded
    # lane matching, which pins the mapped empty capture itself.
    split = "i\u200bd:\ufdfa\u200b"
    assert redactor.contains(split) is False
    assert redactor.scrub_folded(split) == "i\u200bd:\ufdfa***\u200b"


# --- multi-stage and multi-round folded monotonicity ------------------------


def _parity_case(name: str) -> dict[str, Any]:
    for case in REDACTOR_RULE_PARITY["cases"]:
        if case["name"] == name:
            return case
    raise KeyError(name)


@pytest.mark.parametrize(
    ("text", "expected", "expected_spans"),
    [
        (
            "\U0001f510access_token: tok123\npassword: pwd123",
            "\U0001f510access_token: ***",
            [
                {"start": 15, "end": 31, "rule": "oauth", "label": "oauth"},
                {
                    "start": 15,
                    "end": 38,
                    "rule": "password_kv",
                    "label": "password_kv",
                },
            ],
        ),
        (
            "access_token: tok123\U0001f510\npassword: pwd123",
            "access_token: ***",
            [
                {"start": 14, "end": 31, "rule": "oauth", "label": "oauth"},
                {
                    "start": 14,
                    "end": 38,
                    "rule": "password_kv",
                    "label": "password_kv",
                },
            ],
        ),
    ],
    ids=["astral-before", "astral-between"],
)
def test_folded_multistage_astral_spans_use_python_codepoint_offsets(
    text: str, expected: str, expected_spans: list[dict[str, object]]
) -> None:
    rules = _parity_case("folded-monotonic-multistage-oauth-then-kv")["rules"]
    redactor = tors.CompiledRedactor(rules)
    assert "pwd123" not in redactor.scrub(text)
    out = redactor.scrub_folded(text, mode="ascii_printable")
    assert out == expected
    assert "pwd123" not in out
    assert redactor.scrub_folded(out, mode="ascii_printable") == out
    assert redactor.find_spans_folded(text, mode="ascii_printable") == expected_spans
    for span in expected_spans:
        start = span["start"]
        end = span["end"]
        assert isinstance(start, int) and isinstance(end, int)
        assert text[start:end]


def test_folded_multiround_refuses_when_the_raw_shadow_keeps_changing() -> None:
    def build(**options: Any) -> tors.CompiledRedactor:
        return tors.CompiledRedactor(
            [
                tors.Rule.literals("swallow", ["foldmeseed"]),
                _rewrite("forward", 0, "x", "y"),
                _rewrite("seed", 1, "seed", "x"),
                _rewrite("back", 1, "y", "x"),
            ],
            max_rounds=2,
            **options,
        )

    text = "fold\u200bme\nseed"
    thrown = build()
    _expect_round_refusal(lambda: thrown.scrub_folded(text, mode="ascii_printable"))
    _expect_round_refusal(lambda: thrown.scrub(text))
    redacted = build(on_limit_exceeded="redact", overflow_replacement="[overflow]")
    assert redacted.scrub_folded(text, mode="ascii_printable") == "[overflow]"
    assert redacted.scrub(text) == "[overflow]"
    for redactor in (thrown, redacted):
        _expect_report_refusals(redactor, text)


def test_folded_multiround_drop_provenance_preserves_raw_coverage() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.literals("drop", ["aa"], replace=tors.Replace.drop(), stage=0),
            tors.Rule.literals("plant", ["bb"], replace="aa", stage=1),
        ],
        max_rounds=2,
    )

    divergent = 0

    def visit(text: str, remaining: int) -> None:
        nonlocal divergent
        raw = redactor.find_spans(text)
        folded = redactor.find_spans_folded(text, mode="ascii_printable")
        divergent += int(raw != folded)
        for span in raw:
            for position in range(span["start"], span["end"]):
                assert any(
                    projected["start"] <= position < projected["end"]
                    for projected in folded
                ), (text, span, folded)
        if remaining:
            for scalar in ("a", "b", "\u200b", "\n"):
                visit(text + scalar, remaining - 1)

    visit("", 4)
    assert divergent > 0


def test_folded_multistage_budget_does_not_charge_raw_shadow_spans() -> None:
    rules = [
        tors.Rule.kv("token_kv", ["token"], allow_spaces=True, stage=0),
        tors.Rule.kv("password_kv", ["password"], allow_spaces=True, stage=1),
    ]
    redactor = tors.CompiledRedactor(rules, max_spans=1)
    text = "token: tok123\npassword=pwd123"
    with pytest.raises(ValueError, match="max_spans") as refused:
        redactor.scrub(text)
    assert getattr(refused.value, "kind", None) == "span_limit_exceeded"
    out = redactor.scrub_folded(text, mode="nfkc_renderless")
    assert out == "token: ***"
    assert "pwd123" not in out


def test_folded_multistage_unresolved_spans_keep_projected_obligation_geometry() -> None:
    oauth = _parity_case("folded-monotonic-multistage-oauth-then-kv")
    redactor = tors.CompiledRedactor(oauth["rules"])
    assert redactor.find_spans_folded(
        oauth["text"], mode=oauth["fold_mode"], resolve_overlaps=False
    ) == [
        {"start": 14, "end": 30, "rule": "oauth", "label": "oauth"},
        {"start": 14, "end": 20, "rule": "oauth", "label": "oauth"},
        {"start": 21, "end": 37, "rule": "password_kv", "label": "password_kv"},
    ]
    assert redactor.matched_labels_folded(
        oauth["text"], mode=oauth["fold_mode"]
    ) == ["oauth", "password_kv"]

    anchor = _parity_case("folded-monotonic-replacement-created-anchor-multistage")
    redactor = tors.CompiledRedactor(anchor["rules"])
    unresolved = redactor.find_spans_folded(
        anchor["text"], mode=anchor["fold_mode"], resolve_overlaps=False
    )
    assert all(span["rule"] != "password_kv" for span in unresolved)


def test_folded_multistage_span_limit_refusal_does_not_leak_secret() -> None:
    case = _parity_case("folded-multistage-span-limit-throws")
    redactor = tors.CompiledRedactor(
        case["rules"], **_redactor_parity_options(case)
    )
    with pytest.raises(ValueError, match="max_spans") as refused:
        redactor.scrub_folded(case["text"], mode=case["fold_mode"])
    assert getattr(refused.value, "kind", None) == "span_limit_exceeded"
    assert "pwd123" not in str(refused.value)


def test_folded_multistage_unchanged_input_returns_the_original_object() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.kv("token_kv", ["token"], allow_spaces=True, stage=0),
            tors.Rule.kv("password_kv", ["password"], allow_spaces=True, stage=1),
        ]
    )
    text = "status=200"
    assert redactor.scrub_folded(text, mode="ascii_printable") is text
    assert redactor.scrub_folded(text, mode="nfkc_renderless") is text


def test_max_spans_raises_instead_of_truncating() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}],
        max_spans=1,
    )
    assert redactor.scrub("sk-abc12345") == "***"
    two = "sk-abc12345 and sk-def67890"
    with pytest.raises(ValueError, match="max_spans"):
        redactor.scrub(two)
    with pytest.raises(ValueError, match="max_spans"):
        redactor.scrub_report(two)
    with pytest.raises(ValueError, match="max_spans"):
        redactor.find_spans(two)
    with pytest.raises(ValueError, match="max_spans"):
        redactor.find_spans(two, resolve_overlaps=False)
    folded_two = "sk-ab\u200bc12345 and sk-de\u200bf67890"
    with pytest.raises(ValueError, match="max_spans"):
        redactor.scrub_folded(folded_two, mode="ascii_printable")
    with pytest.raises(ValueError, match="max_spans"):
        redactor.find_spans_folded(folded_two, mode="ascii_printable")
    with pytest.raises(ValueError, match="max_spans"):
        redactor.find_spans_folded(folded_two, mode="ascii_printable", resolve_overlaps=False)
    # A raw-only secret and a fold-only one are two resolved spans, so the
    # budget refuses rather than silently dropping the one the union exposed.
    with pytest.raises(ValueError, match="max_spans"):
        redactor.scrub_folded("sk-abc12345 sk-\u200bdef67890", mode="ascii_printable")
    # The one secret both scans find is one span, charged once.
    assert redactor.scrub_folded("sk-abc12345\u200b", mode="ascii_printable") == "***"


# --- input limits and the overflow policy ----------------------------------


def test_max_input_chars_counts_unicode_scalars() -> None:
    # A rule-free redactor is still an input: the cap cannot depend on rules.
    redactor = tors.CompiledRedactor([], max_input_chars=3)
    for text in ["abc", "ééé", "\U0001f600\U0001f600\U0001f600", "\ud800\ud800\ud800"]:
        assert redactor.contains(text) is False, text
        assert len(redactor.scrub(text)) == len(text), text
    for text in ["abcd", "éééé", "\U0001f600" * 4, "\ud800" * 4]:
        with pytest.raises(ValueError, match="max_input_chars") as error:
            redactor.scrub(text)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded", text
    # Zero is a real cap: the empty text fits, one scalar does not.
    zero = tors.CompiledRedactor([], max_input_chars=0)
    assert zero.scrub("") == ""
    with pytest.raises(ValueError) as zero_error:
        zero.contains("a")
    assert getattr(zero_error.value, "kind", None) == "input_limit_exceeded"


def test_every_scan_method_enforces_max_input_chars() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4)], max_input_chars=7
    )
    text = "sk-abc12345"
    assert redactor.scrub("sk-abcd") == "***"
    for entry_point in [
        redactor.scrub,
        redactor.contains,
        redactor.find_spans,
        redactor.scrub_report,
        redactor.scrub_folded,
        redactor.contains_folded,
        redactor.find_spans_folded,
    ]:
        with pytest.raises(ValueError, match="max_input_chars") as error:
            entry_point(text)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded"
    # The guard reads the `str`'s own length, so an oversized input holding
    # lone surrogates or astral scalars is refused the same way — never by the
    # surrogate-safe boundary's `UnicodeEncodeError`, and never after the
    # neutralized copy of it was built.
    for oversized in ["\ud800" * 10, "\U0001f600" * 10]:
        for entry_point in (redactor.scrub, redactor.find_spans):
            with pytest.raises(ValueError) as error:
                entry_point(oversized)
            assert getattr(error.value, "kind", None) == "input_limit_exceeded"


def test_max_input_chars_ignores_a_str_subclass_len_override() -> None:
    class _ShortLenStr(str):
        def __len__(self) -> int:
            return 1

    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4)], max_input_chars=4
    )
    oversized = _ShortLenStr("sk-abc12345")
    assert len(oversized) == 1
    for entry_point in (
        redactor.scrub,
        redactor.contains,
        redactor.find_spans,
        redactor.scrub_report,
        redactor.scrub_folded,
        redactor.contains_folded,
        redactor.find_spans_folded,
    ):
        with pytest.raises(ValueError, match="max_input_chars") as error:
            entry_point(oversized)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded"


def test_max_input_chars_short_circuits_before_utf8_materialization() -> None:
    if sys.implementation.name != "cpython":
        pytest.skip("requires CPython compact-str lazy UTF-8 cache")

    s = "é" * 100_000
    before = sys.getsizeof(s)

    throw_redactor = tors.CompiledRedactor([], max_input_chars=8, on_limit_exceeded="throw")
    for entry_point in (
        throw_redactor.scrub,
        throw_redactor.contains,
        throw_redactor.find_spans,
        throw_redactor.scrub_report,
        throw_redactor.scrub_folded,
        throw_redactor.contains_folded,
        throw_redactor.find_spans_folded,
    ):
        with pytest.raises(ValueError, match="max_input_chars") as error:
            entry_point(s)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded"
        assert sys.getsizeof(s) == before

    redact_redactor = tors.CompiledRedactor([], max_input_chars=8, on_limit_exceeded="redact")
    assert redact_redactor.scrub(s) == "***"
    assert sys.getsizeof(s) == before
    assert redact_redactor.scrub_folded(s) == "***"
    assert sys.getsizeof(s) == before
    assert redact_redactor.contains(s) is True
    assert sys.getsizeof(s) == before
    assert redact_redactor.contains_folded(s) is True
    assert sys.getsizeof(s) == before
    for entry_point in (
        redact_redactor.find_spans,
        redact_redactor.scrub_report,
        redact_redactor.find_spans_folded,
    ):
        with pytest.raises(ValueError, match="max_input_chars") as error:
            entry_point(s)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded"
        assert sys.getsizeof(s) == before

    # Positive control: crossing into the Rust UTF-8 borrow materializes CPython's
    # lazy UTF-8 buffer on an identical compact Latin-1 string.
    control = "é" * 100_000
    assert tors.CompiledRedactor([]).scrub(control) is control
    assert sys.getsizeof(control) > before + 100_000


def test_rule_free_redactor_applies_overflow_policy_to_every_scan_shape() -> None:
    redactor = tors.CompiledRedactor(
        [],
        max_input_chars=1,
        on_limit_exceeded="redact",
        overflow_replacement="[overflow]",
    )
    oversized = "\ud800\ud800"
    assert redactor.scrub(oversized) == "[overflow]"
    assert redactor.scrub_folded(oversized) == "[overflow]"
    assert redactor.contains(oversized) is True
    assert redactor.contains_folded(oversized) is True
    for entry_point in (redactor.find_spans, redactor.scrub_report, redactor.find_spans_folded):
        with pytest.raises(ValueError, match="max_input_chars") as error:
            entry_point(oversized)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded"


def test_overflow_policy_answers_fail_closed() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4)],
        default_replace="[redacted]",
        max_input_chars=7,
        on_limit_exceeded="redact",
        overflow_replacement="[overflow]",
    )
    over = "sk-abc12345"
    # The unread text answers the configured overflow replacement, which is
    # never a rule's own replacement.
    assert redactor.scrub(over) == "[overflow]"
    assert redactor.scrub_folded(over) == "[overflow]"
    assert redactor.contains(over) is True
    assert redactor.contains_folded(over) is True
    for entry_point in (redactor.find_spans, redactor.scrub_report, redactor.find_spans_folded):
        with pytest.raises(ValueError) as error:
            entry_point(over)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded"
    # Within the cap the compiled policy changes nothing.
    assert redactor.scrub("sk-abcd") == "[redacted]"
    assert redactor.contains("sk-abcd") is True
    # Omitted, the overflow replacement is the "***" literal, even when the
    # rule replacement is customized.
    defaulted = tors.CompiledRedactor(
        [], default_replace="[default]", max_input_chars=1, on_limit_exceeded="redact"
    )
    assert defaulted.scrub("ab") == "***"
    assert defaulted.scrub_folded("ab") == "***"


def test_span_limit_uses_overflow_policy_without_fabricating_reports() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4)],
        max_spans=1,
        on_limit_exceeded="redact",
        overflow_replacement="[overflow]",
    )
    text = "sk-abc12345 and sk-def67890"
    assert redactor.scrub(text) == "[overflow]"
    assert redactor.scrub_folded(text) == "[overflow]"
    with pytest.raises(ValueError, match="max_spans") as report_error:
        redactor.scrub_report(text)
    assert getattr(report_error.value, "kind", None) == "span_limit_exceeded"
    for resolve_overlaps in (True, False):
        for entry_point in (redactor.find_spans, redactor.find_spans_folded):
            with pytest.raises(ValueError, match="max_spans") as error:
                entry_point(text, resolve_overlaps=resolve_overlaps)
            assert getattr(error.value, "kind", None) == "span_limit_exceeded"


def test_overflow_policy_does_not_swallow_argument_refusals() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4)],
        max_input_chars=7,
        on_limit_exceeded="redact",
    )
    over = "sk-abc12345"
    # An incoherent fold option is a bad argument, never an overflow: it
    # refuses even though the text is oversized and the policy answers.
    for entry_point in (
        redactor.scrub_folded,
        redactor.contains_folded,
        redactor.find_spans_folded,
    ):
        with pytest.raises(ValueError, match="fold_fullstop") as error:
            entry_point(over, mode="ascii_printable", fold_fullstop=True)
        assert getattr(error.value, "kind", None) == "refused"
        with pytest.raises(ValueError, match="mode") as mode_error:
            entry_point(over, mode="nope")
        assert getattr(mode_error.value, "kind", None) == "refused"
        with pytest.raises(ValueError, match="max_chars") as max_chars_error:
            entry_point(over, max_chars=-1)
        assert getattr(max_chars_error.value, "kind", None) == "refused"
    # The input cap is checked before any fold runs, so an oversized input
    # answers the policy rather than a `max_chars` the fold never reached.
    assert redactor.scrub_folded(over, max_chars=2) == "***"
    # A valid `max_chars` on an oversized REPORT still refuses: reports are
    # never fabricated, whatever the policy.
    with pytest.raises(ValueError) as report_error:
        redactor.find_spans_folded(over, max_chars=2)
    assert getattr(report_error.value, "kind", None) == "input_limit_exceeded"
    # Within the cap, a fold that cannot complete is a limit overflow too:
    # the scrub answers the policy's replacement, while the report refuses.
    assert redactor.scrub_folded("sk-abcd", max_chars=2) == "***"
    with pytest.raises(ValueError, match="max_chars") as char_error:
        redactor.find_spans_folded("sk-abcd", max_chars=2)
    assert getattr(char_error.value, "kind", None) == "char_limit_exceeded"


def test_overflow_replacement_keeps_object_identity_for_an_equal_input() -> None:
    redactor = tors.CompiledRedactor(
        [],
        max_input_chars=2,
        on_limit_exceeded="redact",
        overflow_replacement="abcd",
    )
    text = "abcd"
    assert redactor.scrub(text) is text
    assert redactor.scrub_folded(text) is text
    # A surrogate-bearing input never comes back as the argument, even when
    # its 1:1-neutralized form is exactly the replacement.
    surrogate_bearing = "\ud800" * 4
    neutralized_redactor = tors.CompiledRedactor(
        [],
        max_input_chars=2,
        on_limit_exceeded="redact",
        overflow_replacement="\ufffd" * 4,
    )
    neutralized = neutralized_redactor.scrub(surrogate_bearing)
    assert neutralized == "\ufffd" * 4
    assert neutralized is not surrogate_bearing
    neutralized_folded = neutralized_redactor.scrub_folded(surrogate_bearing)
    assert neutralized_folded == "\ufffd" * 4
    assert neutralized_folded is not surrogate_bearing


def test_input_limit_options_are_validated_at_construction() -> None:
    rule = [tors.Rule.prefix("sk", ["sk-"], min_tail=4)]
    for value in (-1, 2**100):
        with pytest.raises(ValueError, match="max_input_chars") as error:
            tors.CompiledRedactor(rule, max_input_chars=value)
        assert getattr(error.value, "kind", None) == "refused"
    with pytest.raises(ValueError, match="max_input_chars") as bool_error:
        tors.CompiledRedactor(rule, max_input_chars=True)
    assert getattr(bool_error.value, "kind", None) == "refused"

    with pytest.raises(ValueError, match="on_limit_exceeded") as unknown:
        # Deliberately outside the Literal alias: the refusal is the behaviour.
        tors.CompiledRedactor(rule, on_limit_exceeded="nope")  # type: ignore[arg-type]
    assert getattr(unknown.value, "kind", None) == "refused"
    with pytest.raises(TypeError):
        tors.CompiledRedactor(rule, on_limit_exceeded=1)  # type: ignore[arg-type]

    # A replacement under the throw policy has no meaning, so it refuses
    # rather than silently dropping either half of the configuration.
    with pytest.raises(ValueError, match="overflow_replacement") as orphan:
        tors.CompiledRedactor(rule, overflow_replacement="[overflow]")
    assert getattr(orphan.value, "kind", None) == "refused"

    # Config text stays strict: a lone surrogate is the boundary's own
    # UnicodeEncodeError, exactly as every other config string here.
    for kwargs in [
        {"on_limit_exceeded": "\ud800"},
        {"on_limit_exceeded": "redact", "overflow_replacement": "\ud800"},
    ]:
        with pytest.raises(UnicodeEncodeError):
            tors.CompiledRedactor(rule, **kwargs)

    # The accepted spellings, including an explicit throw plus no replacement.
    tors.CompiledRedactor(rule, on_limit_exceeded="throw", overflow_replacement=None)
    tors.CompiledRedactor(rule, on_limit_exceeded="redact", max_input_chars=0)


def test_portable_limits_spec_matches_python_observations() -> None:
    """The shared portable document's pinned observations hold on this surface.

    ``tests/fixtures/redactor-portable-spec.json`` is one JSON spec plus the
    answers every surface must reproduce for it: the Python surface compiles
    it here, and the tors-wasm and ``@azx-pbc/tors`` suites compile the same
    document through ``from_json``, so a divergence between the three fails
    on the surface that drifted rather than passing a per-surface golden.
    """
    portable = json.loads(
        (Path(__file__).parent / "fixtures" / "redactor-portable-spec.json").read_text(
            encoding="utf-8"
        )
    )
    spec = portable["spec"]
    mode = portable["fold_mode"]
    redactor = tors.CompiledRedactor(
        spec["rules"],
        max_input_chars=spec["max_input_chars"],
        on_limit_exceeded=spec["on_limit_exceeded"],
        overflow_replacement=spec["overflow_replacement"],
    )
    for case in portable["within_cap"]:
        text = case["text"]
        assert redactor.scrub(text) == case["scrub"], case["name"]
        assert redactor.scrub_folded(text, mode=mode) == case["scrub_folded"], case["name"]
        assert redactor.contains(text) == case["contains"], case["name"]
        assert redactor.contains_folded(text, mode=mode) == case["contains_folded"], case["name"]
        assert redactor.find_spans(text) == case["spans"], case["name"]
        assert redactor.find_spans_folded(text, mode=mode) == case["folded_spans"], case["name"]
        report = redactor.scrub_report(text)
        assert report["text"] == case["scrub"], case["name"]
        assert report["spans"] == case["spans"], case["name"]
        assert redactor.matched_labels(text) == case["labels"], case["name"]
        assert (
            redactor.matched_labels_folded(text, mode=mode) == case["labels_folded"]
        ), case["name"]

    # A limit overflow is the compiled policy's answer for scrubs and the fire
    # predicate, and an unconditional refusal for every report.
    replacement = spec["overflow_replacement"]
    for case in portable["over_cap"]:
        text = case["text"]
        assert redactor.scrub(text) == replacement, case["name"]
        assert redactor.scrub_folded(text, mode=mode) == replacement, case["name"]
        assert redactor.contains(text) is True, case["name"]
        assert redactor.contains_folded(text, mode=mode) is True, case["name"]
        for report in (
            redactor.find_spans,
            redactor.scrub_report,
            redactor.find_spans_folded,
            redactor.matched_labels,
            lambda text: redactor.matched_labels_folded(text, mode=mode),
        ):
            with pytest.raises(ValueError) as error:
                report(text)
            assert getattr(error.value, "kind", None) == "input_limit_exceeded", case["name"]


# --- fail-closed specs -----------------------------------------------------


@pytest.mark.parametrize(
    "rule",
    [
        # mask_capture on a rule with no capture
        {"kind": "builtin", "name": "x", "builtin": "log:jwt_tokens",
         "replace": {"mode": "mask_capture"}},
        {"kind": "segment", "name": "x", "segments": [{"kind": "literal", "value": "a"}],
         "replace": {"mode": "mask_capture"}},
        # validator on a builtin rule
        {"kind": "builtin", "name": "x", "builtin": "log:jwt_tokens", "validator": "has_digit"},
        # two capturing segments
        {"kind": "segment", "name": "x",
         "segments": [{"kind": "literal", "value": "a", "capture": True},
                      {"kind": "literal", "value": "b", "capture": True}]},
        {"kind": "context", "name": "x", "phrases": ["id"],
         "value_segments": [{"kind": "literal", "value": "a", "capture": True},
                            {"kind": "literal", "value": "b", "capture": True}]},
        # a newline in the context separator
        {"kind": "context", "name": "x", "phrases": ["a"],
         "value_segments": [{"kind": "run", "charset": "token", "min": 1}],
         "sep_chars": " \n"},
        # an unknown template placeholder
        {"kind": "prefix", "name": "x", "prefixes": ["a"], "min_tail": 1,
         "replace": {"mode": "template", "template": "{nope}"}},
        # empty literals / names / keys / prefixes
        {"kind": "segment", "name": "x", "segments": [{"kind": "literal", "value": ""}]},
        {"kind": "prefix", "name": "", "prefixes": ["a"], "min_tail": 1},
        {"kind": "prefix", "name": "x", "prefixes": [""], "min_tail": 1},
        {"kind": "kv", "name": "x", "keys": [""]},
        {"kind": "context", "name": "x", "phrases": [""],
         "value_segments": [{"kind": "run", "charset": "token", "min": 1}]},
        # self-contradictory segment bounds
        {"kind": "segment", "name": "x", "segments": [
            {"kind": "delimited", "delim": "/", "charset": "alnum",
             "min_parts": 3, "max_parts": 2}]},
        {"kind": "segment", "name": "x", "segments": [
            {"kind": "delimited", "delim": "/", "charset": "alnum",
             "min_part_len": 4, "max_part_len": 2}]},
        {"kind": "segment", "name": "x", "segments": [
            {"kind": "run", "charset": "digits", "min": 4, "max": 2}]},
        # a kv key match that needs separators without any
        {"kind": "kv", "name": "x", "keys": ["a"], "key_match": "segment", "separators": ""},
        # separators that are not ASCII
        {"kind": "kv", "name": "x", "keys": ["a"], "key_match": "segment", "separators": "é"},
        {"kind": "kv", "name": "x", "keys": ["a"], "separators": "." * 33},
        # an unknown charset / boundary / segment kind / replace mode
        {"kind": "prefix", "name": "x", "prefixes": ["a"], "min_tail": 1,
         "tail_charset": "nope"},
        {"kind": "prefix", "name": "x", "prefixes": ["a"], "min_tail": 1,
         "left_boundary": "nope"},
        {"kind": "segment", "name": "x", "segments": [{"kind": "nope"}]},
        {"kind": "prefix", "name": "x", "prefixes": ["a"], "min_tail": 1,
         "replace": {"mode": "nope"}},
        # an unknown field (a typo would otherwise be a silently missing rule)
        {"kind": "prefix", "name": "x", "prefixes": ["a"], "min_tail": 1,
         "allow_prefix": ["safe"]},
        # `kv` key-matching options outside the mode they belong to
        {"kind": "kv", "name": "x", "keys": ["password"], "key_match": "exact",
         "split_camel_case": True},
        {"kind": "kv", "name": "x", "keys": ["password"], "key_match": "substring",
         "separator_equivalence": True},
        {"kind": "kv", "name": "x", "keys": ["password"], "case_fold": "unicode",
         "case_insensitive": False},
        # neither a prefix nor a tail
        {"kind": "prefix", "name": "x", "prefixes": [], "min_tail": 1},
    ],
)
def test_invalid_specs_fail_closed(rule: dict[str, object]) -> None:
    with pytest.raises((ValueError, TypeError)):
        tors.CompiledRedactor([rule])


@pytest.mark.parametrize("outer_capture", [False, True], ids=["inner-only", "inner-and-outer"])
def test_nested_capture_flags_fail_closed(outer_capture: bool) -> None:
    rule = {
        "kind": "segment",
        "name": "nested",
        "segments": [
            {
                "kind": "repeat",
                "item": {"kind": "literal", "value": "a", "capture": True},
                "min": 1,
                "max": 1,
                "capture": outer_capture,
            }
        ],
        "replace": tors.Replace.mask_capture(),
    }

    # A Repeat has one capture span for the whole repetition. An item-level
    # flag is ambiguous and must not be silently ignored (or collapse into
    # the outer capture when both are set).
    with pytest.raises(ValueError, match="capture"):
        tors.CompiledRedactor([rule])


def test_non_mapping_rules_and_non_sequence_arguments_are_refused() -> None:
    with pytest.raises(TypeError):
        tors.CompiledRedactor(["not a mapping"])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        tors.CompiledRedactor([{"kind": "prefix", "name": "x", "prefixes": "sk-", "min_tail": 1}])
    with pytest.raises(TypeError):
        tors.CompiledRedactor(
            [{"kind": "prefix", "name": "x", "prefixes": ["a"], "min_tail": "1"}]
        )


def test_surrogates_in_config_specs_are_still_refused() -> None:
    # Text is total over lone surrogates; CONFIG is not. Every string a rule
    # spec carries (and the constructor's own salt/default_replace) is a
    # plain UTF-8 extraction, so a lone surrogate refuses the whole call at
    # the argument boundary — never a silently mangled rule.
    surrogate = "\ud800"
    specs = [
        {"kind": "prefix", "name": surrogate, "prefixes": ["sk-"], "min_tail": 4},
        {"kind": "prefix", "name": "x", "prefixes": [surrogate], "min_tail": 4},
        {"kind": "prefix", "name": "x", "prefixes": ["sk-"], "min_tail": 4, "validator": surrogate},
        {"kind": "segment", "name": "x", "segments": [{"kind": "literal", "value": surrogate}]},
        {"kind": "literals", "name": "x", "literals": [surrogate]},
        {"kind": "prefix", "name": "x", "prefixes": ["sk-"], "min_tail": 4, "replace": surrogate},
        {
            "kind": "prefix",
            "name": "x",
            "prefixes": ["sk-"],
            "min_tail": 4,
            "tail_charset": surrogate,
        },
        {
            "kind": "prefix",
            "name": "x",
            "prefixes": ["sk-"],
            "min_tail": 4,
            "left_boundary": surrogate,
        },
    ]
    for spec in specs:
        with pytest.raises(UnicodeEncodeError):
            tors.CompiledRedactor([spec])
    with pytest.raises(UnicodeEncodeError):
        tors.CompiledRedactor([], salt=surrogate)
    with pytest.raises(UnicodeEncodeError):
        tors.CompiledRedactor([], default_replace=surrogate)
    with pytest.raises(UnicodeEncodeError):
        tors.CompiledKeyMatcher([surrogate])
    with pytest.raises(UnicodeEncodeError):
        tors.CompiledRedactor(
            [{"kind": "prefix", "name": "x", "prefixes": ["sk-"], surrogate: "x"}]
        )


def test_literals_specs_fail_closed() -> None:
    for spec in [
        {"kind": "literals", "name": "known", "literals": []},
        {"kind": "literals", "name": "known", "literals": ["a", ""]},
        {"kind": "literals", "name": "known", "literals": None},
    ]:
        with pytest.raises(ValueError):
            tors.CompiledRedactor([spec])
    # An explicit null for the case flag is a config error, not a default:
    # silently reading it as False would stop matching a differently-cased
    # literal.
    with pytest.raises(TypeError, match="case_insensitive must be a bool"):
        tors.CompiledRedactor(
            [{"kind": "literals", "name": "known", "literals": ["a"], "case_insensitive": None}]
        )
    # The set is not a bare string: `list("abc")` would be three one-letter
    # literals.
    with pytest.raises(TypeError):
        tors.CompiledRedactor([{"kind": "literals", "name": "known", "literals": "abc"}])
    # No capture, so a capture-preserving replacement is refused.
    with pytest.raises(ValueError, match="mask_capture"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "literals",
                    "name": "known",
                    "literals": ["a"],
                    "replace": {"mode": "mask_capture"},
                }
            ]
        )


def test_literals_are_charged_before_deduplication() -> None:
    long = "a" * 40_000
    with pytest.raises(ValueError, match="budget"):
        tors.CompiledRedactor([tors.Rule.literals("known", [long, long])])
    single = tors.CompiledRedactor([tors.Rule.literals("known", [long])])
    assert single.scrub(long) == "***"


def test_compile_budgets_are_enforced() -> None:
    def prefix(index: int, **extra: object) -> dict[str, object]:
        rule: dict[str, object] = {
            "kind": "prefix",
            "name": f"r{index}",
            "prefixes": ["sk-"],
            "min_tail": 4,
        }
        rule.update(extra)
        return rule

    with pytest.raises(ValueError, match="at most 256"):
        tors.CompiledRedactor([prefix(index) for index in range(257)])
    with pytest.raises(ValueError, match="budget"):
        tors.CompiledRedactor(
            [prefix(index, replace={"mode": "literal", "value": "x" * 2048}) for index in range(40)]
        )
    with pytest.raises(ValueError, match="segments"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "segment",
                    "name": "x",
                    "segments": [{"kind": "literal", "value": "a"}] * 17,
                }
            ]
        )
    with pytest.raises(ValueError, match="max_sep_bytes"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "context",
                    "name": "x",
                    "phrases": ["a"],
                    "value_segments": [{"kind": "run", "charset": "token", "min": 1}],
                    "max_sep_bytes": 33,
                }
            ]
        )
    with pytest.raises(ValueError, match="allow"):
        tors.CompiledRedactor([prefix(0, allow_prefixes=[f"/p{i}" for i in range(129)])])
    with pytest.raises(ValueError, match="budget"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "segment",
                    "name": "custom",
                    "segments": [
                        {"kind": "run", "charset": {"chars": "a" * 65_536}, "min": 1}
                    ],
                }
            ]
        )
    with pytest.raises(ValueError, match="repeat"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "segment",
                    "name": "x",
                    "segments": [
                        {
                            "kind": "repeat",
                            "item": {"kind": "run", "charset": "alpha", "min": 1},
                            "min": 1,
                            "max": 17,
                        }
                    ],
                }
            ]
        )


def test_nested_repeat_items_share_the_rules_segment_budget() -> None:
    """A Repeat item is still a segment of the same rule. Counting only the
    top-level vector would let a config nest unbounded recursive matchers past
    the 16-segment compile budget (and eventually past the native stack)."""

    def nested(depth: int) -> dict[str, object]:
        segment = tors.Seg.literal("a")
        for _ in range(depth):
            segment = tors.Seg.repeat(segment, min=1, max=1)
        return tors.Rule.segment("nested", [segment])

    # One literal plus fifteen Repeat items exactly fills the budget.
    assert tors.CompiledRedactor([nested(15)]).scrub("a") == "***"
    with pytest.raises(ValueError, match="segments"):
        tors.CompiledRedactor([nested(16)])


def test_a_lying_len_sequence_is_walked_safely() -> None:
    class Lying(list[str]):
        def __len__(self) -> int:  # noqa: D105 - the lie is the point
            return 2**62

    redactor = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "sk", "prefixes": Lying(["sk-"]), "min_tail": 4}]
    )
    assert redactor.scrub("sk-abc12345") == "***"
    built = tors.Rule.prefix("sk", Lying(["sk-"]), min_tail=4)
    assert built["prefixes"] == ["sk-"]
    assert tors.CompiledRedactor([built]).scrub("sk-abc12345") == "***"
    matcher = tors.CompiledKeyMatcher(Lying(["token"]))
    assert matcher.is_sensitive("x.token.y")


def test_builder_sequence_copy_has_the_same_unbounded_batch_backstop() -> None:
    # A finite 100,001-item input proves the bound without relying on a
    # non-terminating Sequence to make the old path hang.
    with pytest.raises(ValueError, match="prefixes sequence yielded too many items"):
        tors.Rule.prefix("p", ["sk-"] * 100_001)


# --- allowlists, kv key-matching options, and the parity matrix ------------

# The shared cross-surface parity matrix for rule allowlists (`kv` and
# `builtin` rules), `kv` key-matching options, `literals` sets, namespace
# preset builtins, and the wider scan expectations a combined pipeline
# carries, plus their spec refusals. One portable document, consumed unchanged
# by the Rust core tests, the WASM Rust tests, and the built package's JS
# tests.
REDACTOR_RULE_PARITY = json.loads(
    (Path(__file__).parent / "redactor_rule_parity.json").read_text(encoding="utf-8")
)

# The redactor-level options a parity case may carry. Every surface reads the
# same spec keys, so a case that configures one exercises it everywhere.
_REDACTOR_PARITY_OPTIONS = (
    "max_rounds",
    "max_spans",
    "max_input_chars",
    "on_limit_exceeded",
    "overflow_replacement",
    "default_replace",
)

_REDACTOR_PARITY_TOP_LEVEL_KEYS = frozenset({"comment", "cases", "refusals"})

_REDACTOR_PARITY_CASE_KEYS = frozenset(
    {
        "name",
        "rules",
        "text",
        *_REDACTOR_PARITY_OPTIONS,
        "fold_mode",
        "scrub",
        "contains",
        "spans",
        "span_slices",
        "labels",
        "report_counts",
        "scrub_folded",
        "contains_folded",
        "spans_folded",
        "spans_folded_slices",
        "labels_folded",
        "runtime_error",
        "report_error",
    }
)

_REDACTOR_PARITY_REFUSAL_KEYS = frozenset(
    {"name", "rules", "refusal_code", *_REDACTOR_PARITY_OPTIONS}
)

_REDACTOR_PARITY_FOLDED_DEPENDENT_KEYS = frozenset(
    {"contains_folded", "spans_folded", "labels_folded"}
)


def _validate_redactor_parity_matrix(matrix: dict[str, Any]) -> None:
    top_keys = set(matrix.keys())
    unknown_top = sorted(top_keys - _REDACTOR_PARITY_TOP_LEVEL_KEYS)
    assert not unknown_top, f"parity matrix has unknown top-level keys: {unknown_top}"
    missing_top = sorted(_REDACTOR_PARITY_TOP_LEVEL_KEYS - top_keys)
    assert not missing_top, f"parity matrix is missing top-level keys: {missing_top}"

    for case in matrix["cases"]:
        name = case.get("name", "<unnamed>")
        unknown = sorted(set(case.keys()) - _REDACTOR_PARITY_CASE_KEYS)
        assert not unknown, f"parity case {name!r} has unknown keys: {unknown}"
        if "scrub_folded" not in case:
            orphaned = sorted(set(case.keys()) & _REDACTOR_PARITY_FOLDED_DEPENDENT_KEYS)
            assert not orphaned, (
                f"parity case {name!r} has orphaned folded keys without scrub_folded: {orphaned}"
            )
        if "report_counts" in case:
            assert "spans" in case, (
                f"parity case {name!r} has orphaned key 'report_counts' without 'spans'"
            )
        if "span_slices" in case:
            assert "spans" in case, (
                f"parity case {name!r} has orphaned key 'span_slices' without 'spans'"
            )
            assert len(case["span_slices"]) == len(case["spans"]), (
                f"parity case {name!r} span_slices length differs from spans"
            )
        if "spans_folded_slices" in case:
            assert "spans_folded" in case, (
                f"parity case {name!r} has orphaned key 'spans_folded_slices' without "
                "'spans_folded'"
            )
            assert len(case["spans_folded_slices"]) == len(case["spans_folded"]), (
                f"parity case {name!r} spans_folded_slices length differs from spans_folded"
            )

    for refusal in matrix["refusals"]:
        name = refusal.get("name", "<unnamed>")
        unknown = sorted(set(refusal.keys()) - _REDACTOR_PARITY_REFUSAL_KEYS)
        assert not unknown, f"parity refusal {name!r} has unknown keys: {unknown}"


def test_cross_surface_parity_matrix_schema_is_strict() -> None:
    _validate_redactor_parity_matrix(REDACTOR_RULE_PARITY)

    with pytest.raises(AssertionError, match="extra_top"):
        _validate_redactor_parity_matrix(
            {"comment": "", "cases": [], "refusals": [], "extra_top": True}
        )
    with pytest.raises(AssertionError, match=r"typo-case.*scurb"):
        _validate_redactor_parity_matrix(
            {
                "comment": "",
                "cases": [
                    {"name": "typo-case", "rules": [], "text": "x", "scrub": "x", "scurb": "x"}
                ],
                "refusals": [],
            }
        )
    with pytest.raises(AssertionError, match=r"typo-refusal.*refusal_cod"):
        _validate_redactor_parity_matrix(
            {
                "comment": "",
                "cases": [],
                "refusals": [
                    {"name": "typo-refusal", "rules": [], "refusal_cod": "invalid_spec"}
                ],
            }
        )
    with pytest.raises(AssertionError, match=r"orphan-folded.*spans_folded"):
        _validate_redactor_parity_matrix(
            {
                "comment": "",
                "cases": [
                    {
                        "name": "orphan-folded",
                        "rules": [],
                        "text": "x",
                        "scrub": "x",
                        "spans_folded": [],
                    }
                ],
                "refusals": [],
            }
        )
    with pytest.raises(AssertionError, match=r"orphan-counts.*report_counts"):
        _validate_redactor_parity_matrix(
            {
                "comment": "",
                "cases": [
                    {
                        "name": "orphan-counts",
                        "rules": [],
                        "text": "x",
                        "scrub": "x",
                        "report_counts": {},
                    }
                ],
                "refusals": [],
            }
        )


def _redactor_parity_options(case: dict) -> dict:
    return {key: case[key] for key in _REDACTOR_PARITY_OPTIONS if key in case}


def _assert_parity_scan_refusal(
    calls: list[Callable[[], object]], expected_kind: str, name: str
) -> None:
    for call in calls:
        with pytest.raises(ValueError) as refused:
            call()
        assert getattr(refused.value, "kind", None) == expected_kind, name


@pytest.mark.parametrize("mode", _FOLD_MODES)
def test_matched_labels_folded_agrees_for_every_namespace_preset(mode: str) -> None:
    cases = [
        case
        for case in REDACTOR_RULE_PARITY["cases"]
        if case["name"].startswith("builtin-") and case["name"].endswith("-preset")
    ]
    assert len(cases) == 7
    for case in cases:
        redactor = tors.CompiledRedactor(case["rules"])
        text = case["text"]
        labels = redactor.matched_labels_folded(text, mode=mode)
        expected = sorted(
            {
                span["label"]
                for span in redactor.find_spans_folded(
                    text, mode=mode, resolve_overlaps=False
                )
            }
        )
        assert labels == expected, (case["name"], mode)
        assert bool(labels) is redactor.contains_folded(text, mode=mode), (
            case["name"],
            mode,
        )


@pytest.fixture(scope="module")
def _validated_redactor_parity_matrix() -> None:
    _validate_redactor_parity_matrix(REDACTOR_RULE_PARITY)


@pytest.mark.usefixtures("_validated_redactor_parity_matrix")
@pytest.mark.parametrize("case", REDACTOR_RULE_PARITY["cases"], ids=lambda case: case["name"])
def test_rules_match_the_cross_surface_parity_matrix(case: dict) -> None:
    redactor = tors.CompiledRedactor(case["rules"], **_redactor_parity_options(case))
    text = case["text"]
    mode = case.get("fold_mode", "ascii_printable")
    if "runtime_error" in case:
        _assert_parity_scan_refusal(
            [
                lambda: redactor.scrub(text),
                lambda: redactor.scrub_folded(text, mode=mode),
                lambda: redactor.scrub_report(text),
                lambda: redactor.find_spans(text),
                lambda: redactor.find_spans_folded(text, mode=mode),
            ],
            case["runtime_error"],
            case["name"],
        )
        return
    scrubbed = redactor.scrub(text)
    assert scrubbed == case["scrub"], case["name"]
    if "report_error" in case:
        if "scrub_folded" in case:
            assert redactor.scrub_folded(text, mode=mode) == case["scrub_folded"], case["name"]
        _assert_parity_scan_refusal(
            [
                lambda: redactor.scrub_report(text),
                lambda: redactor.find_spans(text),
                lambda: redactor.find_spans_folded(text, mode=mode),
            ],
            case["report_error"],
            case["name"],
        )
        return
    # A combined case carries the wider scan expectations; each one is asserted
    # when present, so a surface that wires only the plain scrub cannot pass
    # the document.
    if "contains" in case:
        assert redactor.contains(text) is case["contains"], case["name"]
    if "spans" in case:
        spans = redactor.find_spans(text)
        assert spans == case["spans"], case["name"]
        if "span_slices" in case:
            assert [text[span["start"] : span["end"]] for span in spans] == case[
                "span_slices"
            ], case["name"]
    if "labels" in case:
        assert redactor.matched_labels(text) == case["labels"], case["name"]
    if "report_counts" in case:
        report = redactor.scrub_report(text)
        assert report["text"] == scrubbed, case["name"]
        assert report["counts"] == case["report_counts"], case["name"]
        assert report["spans"] == case["spans"], case["name"]
    if "scrub_folded" in case:
        folded = redactor.scrub_folded(text, mode=mode)
        assert folded == case["scrub_folded"], case["name"]
        assert redactor.contains_folded(text, mode=mode) is case["contains_folded"], case["name"]
        folded_spans = redactor.find_spans_folded(text, mode=mode)
        assert folded_spans == case["spans_folded"], case["name"]
        if "spans_folded_slices" in case:
            assert [
                text[span["start"] : span["end"]] for span in folded_spans
            ] == case["spans_folded_slices"], case["name"]
        if "labels_folded" in case:
            assert (
                redactor.matched_labels_folded(text, mode=mode) == case["labels_folded"]
            ), case["name"]


@pytest.mark.parametrize(
    "case", REDACTOR_RULE_PARITY["refusals"], ids=lambda case: case["name"]
)
def test_rules_refuse_the_cross_surface_parity_matrix(case: dict) -> None:
    # The matrix pins *that* a surface refuses each document; each surface's
    # own error class is the one its other spec refusals use. A wrong-typed
    # field (`null` where a boolean belongs) is the direct mapping schema's
    # `TypeError`, every content refusal is its `ValueError`.
    with pytest.raises((TypeError, ValueError)):
        tors.CompiledRedactor(case["rules"], **_redactor_parity_options(case))


def test_every_log_lane_and_preset_has_a_non_vacuous_one_round_parity_case() -> None:
    one_round_cases = [
        case
        for case in REDACTOR_RULE_PARITY["cases"]
        if case["name"].startswith("one-round-log-")
    ]
    by_name = {case["name"]: case for case in one_round_cases}
    assert len(by_name) == len(one_round_cases), "duplicate one-round case names"
    for lane in ("default", "all", *tors.LOG_RULES_ALL):
        name = f"one-round-log-{lane}"
        assert name in by_name, f"missing one-round parity case {name}"
        case = by_name[name]
        assert case.get("max_rounds") == 1, name
        assert case.get("scrub") != case.get("text"), name
        rules = case["rules"]
        assert len(rules) == 1 and rules[0].get("builtin") == f"log:{lane}", name
        redactor = tors.CompiledRedactor(
            rules, **_redactor_parity_options(case)
        )
        spans = redactor.find_spans(case["text"])
        assert spans, name
        assert redactor.scrub(case["text"]) == case["scrub"], name
    for case in one_round_cases:
        assert case.get("max_rounds") == 1, case["name"]
        assert case.get("scrub") != case.get("text"), case["name"]
        redactor = tors.CompiledRedactor(
            case["rules"], **_redactor_parity_options(case)
        )
        assert redactor.find_spans(case["text"]), case["name"]


def test_scrub_support_one_round_redactor_guardrails() -> None:
    for selection in ("uri_userinfo", "log:uri_userinfo"):
        redactor = one_round_redactor(selection)
        assert (
            redactor.scrub("postgres://user:SECRETPW123@db/app")
            == "postgres://user:***@db/app"
        )

    detail_text = "ok\nDETAIL:  Key (id)=(SECRETROW) exists.\nnext"
    for selection in ("pg_detail_lines", "log:pg_detail_lines"):
        redactor = one_round_redactor(selection)
        assert redactor.scrub(detail_text) == "ok\n\nnext"
        assert "SECRETROW" not in redactor.scrub(detail_text)

    preset_text = "Authorization: Bearer Cookie: sid=SECRET123"
    for selection in ("default", "log:default"):
        assert (
            one_round_redactor(selection).scrub(preset_text)
            == "Authorization: Bearer Cookie: ***"
        )
    for selection in ("all", "log:all"):
        assert (
            one_round_redactor(selection).scrub(preset_text)
            == "Authorization: Bearer Cookie: ***"
        )

    for selection in (
        ["uri_userinfo", "pg_detail_lines"],
        ("uri_userinfo",),
        [],
        None,
        42,
    ):
        with pytest.raises(TypeError, match="single lane or preset"):
            one_round_redactor(selection)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unknown lane or preset"):
        one_round_redactor("log:none")


def test_scrub_support_vocabulary_is_published_and_unique() -> None:
    for names in (
        API_KEY_HEADER_NAMES,
        OAUTH_KEY_NAMES,
        AUTH_HEADER_NAMES,
        CRED_PARAM_NAMES,
        CRED_PARAM_NAMES_EXTENDED,
    ):
        assert names
        assert len(names) == len(set(names))
    assert set(CRED_PARAM_NAMES) < set(CRED_PARAM_NAMES_EXTENDED)
    assert {"authorization", "proxy-authorization", "proxy_authorization"} == set(
        AUTH_HEADER_NAMES
    )
    assert {"x-api-key", "x-goog-api-key", "api_key", "x_goog_api_key"} <= set(
        API_KEY_HEADER_NAMES
    )
    assert {"access_token", "refresh_token", "client_secret", "id_token"} <= set(
        OAUTH_KEY_NAMES
    )


def test_scrub_support_assertion_helpers_observe_public_contracts() -> None:
    assert (
        assert_fixed_point(
            "Authorization: Bearer TOPSECRET123",
            ["auth_headers"],
            "Authorization: Bearer ***",
        )
        == "Authorization: Bearer ***"
    )
    assert (
        assert_one_round_stable(
            "postgres://user:SECRETPW123@db/app",
            "uri_userinfo",
            expected="postgres://user:***@db/app",
        )
        == "postgres://user:***@db/app"
    )
    assert (
        assert_one_round_stable(
            "Authorization: Bearer Cookie: sid=SECRET123",
            "default",
            expected="Authorization: Bearer Cookie: ***",
        )
        == "Authorization: Bearer Cookie: ***"
    )

    text = "Authorization: Bearer TOPSECRET123"
    spans = assert_span_splice(text, one_round_redactor("auth_headers"))
    assert [text[span["start"] : span["end"]] for span in spans] == ["TOPSECRET123"]

    detail_text = "ok\nDETAIL:  Key (id)=(SECRETROW) exists.\nnext"
    assert assert_span_splice(
        detail_text,
        one_round_redactor("pg_detail_lines"),
        replacement="",
    )


@pytest.mark.parametrize(
    "rule",
    [
        tors.Rule.builtin("b", "log:jwt_tokens"),
        tors.Rule.prefix("p", ["sk-"]),
        tors.Rule.literals("l", ["alpha-secret"]),
        tors.Rule.segment("s", [tors.Seg.literal("a")]),
        tors.Rule.context("c", ["dob"], [tors.Seg.digits(8)]),
        tors.Rule.kv("k", ["password"]),
        tors.Rule.url("u"),
    ],
    ids=["builtin", "prefix", "literals", "segment", "context", "kv", "url"],
)
def test_every_rule_builder_emits_the_allowlist_options(rule: dict[str, object]) -> None:
    """Every rule kind carries the exemption fields, so a rule that needs one
    is not confined to a subset of the builders."""
    assert rule["allow_prefixes"] == []
    assert rule["allow_exact"] == []
    assert rule["allow_case_insensitive"] is False


def test_url_builder_honours_allow_exact_and_allow_prefixes() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.url(
                "u",
                allow_exact=["https://svc:pw@exact.example/ok"],
                allow_prefixes=["https://public.example/docs/"],
            )
        ]
    )
    assert (
        redactor.scrub(
            "https://svc:pw@exact.example/ok "
            "https://public.example/docs/guide "
            "https://private.example/secret"
        )
        == "https://svc:pw@exact.example/ok https://public.example/docs/guide ***"
    )


def test_a_builtin_rule_exempts_its_own_matches() -> None:
    """The allowlist filters the built-in rule's own spans, and its case
    folding is the ASCII auth-scheme vocabulary's."""

    def redactor(**options: object) -> tors.CompiledRedactor:
        return tors.CompiledRedactor(
            [tors.Rule.builtin("bearer", "log:bare_bearer", **options)]  # type: ignore[arg-type]
        )

    folded = redactor(allow_exact=["TRUSTED-token-1234567890"], allow_case_insensitive=True)
    assert (
        folded.scrub("Bearer trusted-token-1234567890")
        == "Bearer trusted-token-1234567890"
    )
    assert folded.scrub("Bearer other-token-1234567890") == "Bearer ***"

    # Without the flag the comparison is case-sensitive: the exemption is the
    # spelling the caller wrote, not an approximation of it.
    literal = redactor(allow_exact=["TRUSTED-token-1234567890"])
    assert literal.scrub("Bearer trusted-token-1234567890") == "Bearer ***"


def test_an_allowlist_folds_ascii_case_only() -> None:
    """`allow_case_insensitive` follows the RFC 9110 auth-scheme rule: ASCII
    letters fold, every other scalar compares exactly, so `VÉ` does not exempt
    `vé`."""

    def token_redactor(allow_prefixes: list[str]) -> tors.CompiledRedactor:
        return tors.CompiledRedactor(
            [
                tors.Rule.prefix(
                    "sk",
                    ["sk-"],
                    min_tail=4,
                    allow_prefixes=allow_prefixes,
                    allow_case_insensitive=True,
                )
            ]
        )

    assert token_redactor(["SK-PUB"]).scrub("sk-public") == "sk-public"
    assert token_redactor(["SK-PUB"]).scrub("sk-private") == "***"

    def value_redactor(allow_exact: list[str]) -> tors.CompiledRedactor:
        return tors.CompiledRedactor(
            [
                tors.Rule.segment(
                    "seg",
                    [tors.Seg.literal("vé")],
                    left_boundary="none",
                    right_boundary="none",
                    allow_exact=allow_exact,
                    allow_case_insensitive=True,
                )
            ]
        )

    assert value_redactor(["vé"]).scrub("vé") == "vé"
    assert value_redactor(["VÉ"]).scrub("vé") == "***"


def test_allow_case_insensitive_is_refused_as_an_explicit_null() -> None:
    """Omitted means `False`; `None` is a config error, so a mistaken
    `config.get("flag")` cannot quietly disable an exemption's case folding."""
    with pytest.raises(TypeError, match="allow_case_insensitive must be a bool"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "kv",
                    "name": "x",
                    "keys": ["password"],
                    "allow_case_insensitive": None,
                }
            ]
        )
    omitted = tors.CompiledRedactor(
        [{"kind": "kv", "name": "x", "keys": ["password"], "allow_exact": ["PUBLIC"]}]
    )
    assert omitted.scrub("password=public&password=PUBLIC") == "password=***&password=PUBLIC"


def test_kv_key_matching_options_match_the_key_matcher() -> None:
    """A `kv` rule's key lookup is the shared engine asked a delimiter-shaped
    question, so each option means what `CompiledKeyMatcher` says it means."""
    text = "userApiKey=secret&x-api-key=other&x.apikey=third&xapikey=fourth"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "kv",
                ["api_key"],
                key_match="segment",
                anchors=[],
                split_camel_case=True,
                separator_equivalence=True,
            )
        ]
    )
    assert redactor.scrub(text) == "userApiKey=***&x-api-key=***&x.apikey=third&xapikey=fourth"
    assert tors.CompiledKeyMatcher(
        ["api_key"], split_camel_case=True, separator_equivalence=True
    ).is_sensitive("userApiKey")

    # The Unicode fold reaches the same case equivalents the matcher does.
    unicode_fold = tors.CompiledRedactor(
        [tors.Rule.kv("kv", ["password"], case_fold="unicode")]
    )
    assert unicode_fold.scrub("paſsword=secret") == "paſsword=***"
    ascii_fold = tors.CompiledRedactor([tors.Rule.kv("kv", ["password"])])
    assert ascii_fold.scrub("paſsword=secret") == "paſsword=secret"


def test_kv_exact_key_match_honours_separator_equivalence() -> None:
    """A `kv` rule's `exact` key lookup accepts every configured separator
    spelling of the key token, exactly as the standalone matcher does."""
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "kv",
                ["set-cookie", "x-csrf-token", "cookie"],
                key_match="exact",
                anchors=[],
                separator_equivalence=True,
            )
        ]
    )
    assert (
        redactor.scrub("set-cookie=1&set_cookie=2&x_csrf_token=3&cookie=4")
        == "set-cookie=***&set_cookie=***&x_csrf_token=***&cookie=***"
    )
    # A registration glued into a longer token stays untouched.
    assert (
        redactor.scrub("cookie_banner=5&cookie_consent=6&mycookie=7&x-set-cookie=8")
        == "cookie_banner=5&cookie_consent=6&mycookie=7&x-set-cookie=8"
    )

    # The anchors that judge a key's own start still hold in exact mode.
    query = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "kv",
                ["set_cookie"],
                key_match="exact",
                anchors=["query"],
                separator_equivalence=True,
            )
        ]
    )
    assert query.scrub("?set_cookie=1") == "?set_cookie=***"
    header = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "kv",
                ["set-cookie"],
                key_match="exact",
                anchors=["header"],
                separator_equivalence=True,
            )
        ]
    )
    assert header.scrub("Set_Cookie:2") == "Set_Cookie:***"


def test_kv_unicode_substring_matching_admits_fold_equivalent_key_characters() -> None:
    """Unicode key folding must happen inside the whole enclosing key token.

    A registered ASCII key carries the folded form of ``ſ``, so that scalar
    belongs to the token just as surely as a non-ASCII spelling registered
    directly does. Cutting the token first would hide a sensitive substring.
    """
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "kv",
                ["password"],
                key_match="substring",
                anchors=[],
                case_fold="unicode",
            )
        ]
    )

    assert redactor.scrub("xpaſswordy=secret") == "xpaſswordy=***"
    assert redactor.scrub("xpa🔐swordy=secret") == "xpa🔐swordy=secret"

    dropped = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "kv",
                ["password"],
                key_match="substring",
                anchors=[],
                case_fold="unicode",
                replace=tors.Replace.drop(),
            )
        ]
    )
    assert dropped.scrub("xpaſswordy=secret") == "x"

    spaced_registration = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "kv",
                ["password", "foo bar"],
                key_match="substring",
                anchors=[],
                case_fold="unicode",
            )
        ]
    )
    assert spaced_registration.scrub("password other=secret") == "password other=secret"


def test_the_kv_option_builder_is_the_direct_mapping() -> None:
    """A `kv` rule built with the three key-matching options and the same rule
    written as a portable mapping are one document, so either spelling compiles
    to the same engine."""
    built = tors.Rule.kv(
        "kv",
        ["api_key"],
        key_match="segment",
        anchors=[],
        split_camel_case=True,
        separator_equivalence=True,
    )
    direct = {
        "kind": "kv",
        "name": "kv",
        "keys": ["api_key"],
        "key_match": "segment",
        "anchors": [],
        "split_camel_case": True,
        "separator_equivalence": True,
        "allow_prefixes": [],
        "allow_exact": [],
        "allow_case_insensitive": False,
    }
    assert {field: built[field] for field in direct} == direct
    text = "userApiKey=secret&x-api-key=other"
    assert (
        tors.CompiledRedactor([built]).scrub(text)
        == tors.CompiledRedactor([direct]).scrub(text)
        == "userApiKey=***&x-api-key=***"
    )


def test_allowlists_are_charged_before_deduplication() -> None:
    """`MAX_SPEC_BYTES` weighs the entries as written, before the prefix-free
    pruning that would otherwise collapse a thousand-byte family to one entry:
    the pruned list is what a scan uses, not what the budget charges."""
    base = "sk-" + "x" * 1000

    def redactor(count: int) -> tors.CompiledRedactor:
        return tors.CompiledRedactor(
            [
                tors.Rule.prefix(
                    "sk",
                    ["sk-"],
                    min_tail=4,
                    allow_prefixes=[base] + [f"{base}{i}" for i in range(count)],
                )
            ]
        )

    # Every entry but the first is a longer spelling of the same prefix, so the
    # scan keeps one: 40 of them compile, and 70 raw entries refuse.
    assert redactor(40).scrub(f"{base}zz") == f"{base}zz"
    with pytest.raises(ValueError, match="budget"):
        redactor(70)


# --- the key matcher -------------------------------------------------------

WFA_KEYS = [
    "authorization",
    "cookie",
    "password",
    "passwd",
    "secret",
    "token",
    "credential",
    "credentials",
    "session",
    "api.key",
    "api-key",
    "api_key",
    "apikey",
    "email",
]


def test_key_matcher_matches_the_wfa_segment_contract() -> None:
    matcher = tors.CompiledKeyMatcher(WFA_KEYS, match_mode="segment", separators="._-")
    assert matcher.is_sensitive("http.request.header.authorization") is True
    assert matcher.is_sensitive("gen_ai.session.id") is True
    assert matcher.is_sensitive("user.email") is True
    assert matcher.is_sensitive("tokenizer.version") is False
    # Multi-segment entries match across separators; the whole entry, not a
    # segment of it.
    assert matcher.is_sensitive("x.api-key.v1") is True
    assert matcher.is_sensitive("x.api_key") is True
    assert matcher.is_sensitive("x.api.key.v1") is True
    assert matcher.is_sensitive("x.api") is False
    # `.matching_key` returns the configured spelling, not a slice of input.
    assert matcher.matching_key("http.request.header.authorization") == "authorization"
    assert matcher.matching_key("x.api-key.v1") == "api-key"
    assert matcher.matching_key("x.api.key.v1") == "api.key"
    assert matcher.matching_key("x.api_key") == "api_key"
    assert matcher.matching_key("nope") is None


def test_key_matcher_exact_and_substring_modes() -> None:
    exact = tors.CompiledKeyMatcher(["token"], match_mode="exact")
    assert exact.is_sensitive("token") is True
    assert exact.is_sensitive("x.token") is False
    substring = tors.CompiledKeyMatcher(["token"], match_mode="substring")
    assert substring.is_sensitive("tokenizer") is True
    assert substring.matching_key("my-token-here") == "token"


def test_key_matcher_exact_keys_precede_and_tie_break_deterministically() -> None:
    matcher = tors.CompiledKeyMatcher(
        ["token"], match_mode="substring", exact_keys=["authorization"]
    )
    assert matcher.matching_key("authorization") == "authorization"
    # earliest start, then longest pattern, then earliest registration index.
    assert tors.CompiledKeyMatcher(["key", "api_key"], match_mode="substring").matching_key(
        "api_key"
    ) == "api_key"
    assert tors.CompiledKeyMatcher(["abc", "abcd"], match_mode="substring").matching_key(
        "zabcd"
    ) == "abcd"
    assert tors.CompiledKeyMatcher(["aa", "bb"], match_mode="substring").matching_key(
        "aabb"
    ) == "aa"
    assert tors.CompiledKeyMatcher(["ab", "abc"], match_mode="substring").matching_key(
        "abc"
    ) == "abc"


def test_key_matcher_honours_case_sensitivity_and_custom_separators() -> None:
    insensitive = tors.CompiledKeyMatcher(["token"], match_mode="exact")
    assert insensitive.is_sensitive("TOKEN") is True
    sensitive = tors.CompiledKeyMatcher(["token"], match_mode="exact", case_insensitive=False)
    assert sensitive.is_sensitive("TOKEN") is False
    custom = tors.CompiledKeyMatcher(["secret"], match_mode="segment", separators="/")
    assert custom.is_sensitive("config/secret") is True
    assert custom.is_sensitive("config.secret") is False


def test_key_matcher_refuses_invalid_arguments() -> None:
    with pytest.raises(ValueError, match="match_mode"):
        tors.CompiledKeyMatcher(["a"], match_mode="nope")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="separators"):
        tors.CompiledKeyMatcher(["a"], match_mode="segment", separators="")
    with pytest.raises(ValueError, match="ASCII"):
        tors.CompiledKeyMatcher(["a"], match_mode="segment", separators="é")
    with pytest.raises(ValueError, match="non-empty"):
        tors.CompiledKeyMatcher([""])
    with pytest.raises(TypeError):
        tors.CompiledKeyMatcher("token")  # type: ignore[arg-type]


def test_key_matcher_requires_one_of_keys_or_exact_keys() -> None:
    with pytest.raises(ValueError, match="empty"):
        tors.CompiledKeyMatcher([], exact_keys=[])
    with pytest.raises(ValueError, match="non-empty"):
        tors.CompiledKeyMatcher([], exact_keys=[""])


def test_key_matcher_enforces_spec_budgets() -> None:
    with pytest.raises(ValueError, match="too many keys") as exc_count:
        tors.CompiledKeyMatcher([f"k{i}" for i in range(4097)])
    assert getattr(exc_count.value, "kind", None) == "refused"

    with pytest.raises(ValueError, match="budget") as exc_bytes:
        tors.CompiledKeyMatcher(["k" * 4096 + str(i) for i in range(20)])
    assert getattr(exc_bytes.value, "kind", None) == "refused"


def test_key_matcher_segmentation_options_are_off_by_default() -> None:
    # Both segmentations are opt-in: the default matcher keeps distinguishing
    # a separator spelling and does not see camelCase boundaries.
    matcher = tors.CompiledKeyMatcher(["api_key"])
    assert matcher.matching_key("x_api_key") == "api_key"
    assert matcher.matching_key("x-api-key") is None
    assert matcher.matching_key("xApiKey") is None


@pytest.mark.parametrize(
    ("key", "entry"),
    [
        ("userApiKey", "api"),  # L -> U
        ("v2Token", "token"),  # D -> U
        ("parseHTTPResponse", "http"),  # U -> UL
        ("userOAuthToken", "oauth"),  # U -> UL inside an acronym run
        ("HTTPAuthorization", "authorization"),
        ("oauth2Token", "token"),
    ],
    ids=[
        "lower-upper",
        "digit-upper",
        "upper-upper-lower",
        "acronym-tail",
        "acronym-prefix",
        "digit-run",
    ],
)
def test_key_matcher_splits_camel_case_boundaries(key: str, entry: str) -> None:
    matcher = tors.CompiledKeyMatcher([entry], split_camel_case=True)
    assert matcher.matching_key(key) == entry
    assert matcher.is_sensitive(key) is True


@pytest.mark.parametrize(
    ("key", "entry"),
    [
        ("ab1cd", "ab"),  # L -> D
        ("AB1cd", "ab"),  # U -> D
        ("123abc", "abc"),  # D -> L
        ("user\u00dcser", "user"),  # non-ASCII
    ],
    ids=["lower-digit", "upper-digit", "digit-lower", "non-ascii"],
)
def test_key_matcher_leaves_other_transitions_whole(key: str, entry: str) -> None:
    assert tors.CompiledKeyMatcher([entry], split_camel_case=True).matching_key(key) is None


def test_key_matcher_camel_splitting_can_be_the_only_segmentation() -> None:
    matcher = tors.CompiledKeyMatcher(["api"], split_camel_case=True, separators="")
    assert matcher.matching_key("userApiKey") == "api"
    assert matcher.is_sensitive("user_api_key") is False
    # The empty-separator refusal survives while camel splitting stays off.
    with pytest.raises(ValueError, match="separators"):
        tors.CompiledKeyMatcher(["api"], separators="")


def test_key_matcher_camel_splitting_honours_case_sensitivity() -> None:
    matcher = tors.CompiledKeyMatcher(["Api"], split_camel_case=True, case_insensitive=False)
    assert matcher.matching_key("userApiKey") == "Api"
    assert matcher.matching_key("userapiKey") is None


def test_key_matcher_segmentation_options_leave_exact_keys_literal() -> None:
    matcher = tors.CompiledKeyMatcher(
        ["other"],
        exact_keys=["api", "api_key"],
        split_camel_case=True,
        separator_equivalence=True,
    )
    assert matcher.matching_key("api") == "api"
    assert matcher.matching_key("api_key") == "api_key"
    assert matcher.matching_key("userApiKey") is None
    assert matcher.matching_key("x-api-key") is None


def test_key_matcher_registered_camel_case_patterns_stay_literal() -> None:
    matcher = tors.CompiledKeyMatcher(
        ["apiKey"], split_camel_case=True, separator_equivalence=True
    )
    assert matcher.matching_key("my-apiKey-v1") == "apiKey"
    assert matcher.matching_key("my-api-key") is None


@pytest.mark.parametrize(
    ("entry", "key"),
    [
        ("api_key", "x-api-key"),
        ("api_key", "x.api.key"),
        ("api_key", "x_api_key"),
        ("api_key", "x-api.key"),
        ("api_key", "x.api-key"),
        ("b_c", "xa.b-c"),
    ],
    ids=["dash", "dot", "underscore", "dot-dash", "dot-dash-mixed", "mixed-segments"],
)
def test_key_matcher_separator_equivalence_matches_every_spelling(entry: str, key: str) -> None:
    matcher = tors.CompiledKeyMatcher([entry], separator_equivalence=True)
    assert matcher.matching_key(key) == entry
    assert matcher.is_sensitive(key) is True


def test_key_matcher_separator_equivalence_never_collapses_empty_segments() -> None:
    matcher = tors.CompiledKeyMatcher(["api_key"], separator_equivalence=True)
    assert matcher.matching_key("apikey") is None
    assert matcher.matching_key("api__key") is None
    assert (
        tors.CompiledKeyMatcher(["_api_"], separator_equivalence=True).matching_key("api") is None
    )
    assert tors.CompiledKeyMatcher(["."], separator_equivalence=True).matching_key("a.b") is None
    pair = tors.CompiledKeyMatcher(["a_b"], separator_equivalence=True)
    assert pair.matching_key("a-b") == "a_b"
    assert pair.matching_key("a..b") is None


def test_key_matcher_separator_equivalence_reports_the_spelling_present() -> None:
    matcher = tors.CompiledKeyMatcher(["api_key", "api-key"], separator_equivalence=True)
    assert matcher.matching_key("x.api-key.v1") == "api-key"
    assert matcher.matching_key("x_api_key.v1") == "api_key"
    # A literal spelling outranks registration order, in either order.
    reversed_registration = tors.CompiledKeyMatcher(
        ["api-key", "api_key"], separator_equivalence=True
    )
    assert reversed_registration.matching_key("x_api_key.v1") == "api_key"
    # With no equivalent spelling present, the earliest registration wins.
    canonical = tors.CompiledKeyMatcher(["api.key", "api_key"], separator_equivalence=True)
    assert canonical.matching_key("x-api-key.v1") == "api.key"
    earliest = tors.CompiledKeyMatcher(["api_key", "api.key"], separator_equivalence=True)
    assert earliest.matching_key("x-api-key.v1") == "api_key"
    sensitive = tors.CompiledKeyMatcher(
        ["api_key", "api-key"], separator_equivalence=True, case_insensitive=False
    )
    assert sensitive.matching_key("x-api-key.v1") == "api-key"
    assert sensitive.matching_key("x_api_key.v1") == "api_key"
    assert sensitive.matching_key("x-API-KEY.v1") is None


def test_key_matcher_separator_equivalence_covers_exact_matches() -> None:
    """``exact`` matching accepts any configured separator spelling of the
    whole key, and still means the whole key."""
    matcher = tors.CompiledKeyMatcher(
        ["set-cookie", "x-csrf-token", "cookie"],
        match_mode="exact",
        separator_equivalence=True,
    )
    for key in ["set-cookie", "set_cookie", "set.cookie", "x_csrf_token", "cookie"]:
        assert matcher.matching_key(key) is not None, key
        assert matcher.is_sensitive(key) is True, key
    for key in ["cookie_banner", "cookie_consent", "mycookie", "x-set-cookie"]:
        assert matcher.matching_key(key) is None, key

    # A positional 1-to-1 fold never drops or doubles a segment, and only the
    # configured separator bytes fold.
    assert (
        tors.CompiledKeyMatcher(
            ["api_key"], match_mode="exact", separator_equivalence=True
        ).matching_key("apikey")
        is None
    )
    narrow = tors.CompiledKeyMatcher(
        ["a_b"], match_mode="exact", separators="z_", separator_equivalence=True
    )
    assert narrow.matching_key("a_b") == "a_b"
    assert narrow.matching_key("a-b") is None

    # `exact_keys` stay literal whatever the mode.
    literal = tors.CompiledKeyMatcher(
        ["other"], exact_keys=["api_key"], match_mode="exact", separator_equivalence=True
    )
    assert literal.matching_key("api_key") == "api_key"
    assert literal.matching_key("api-key") is None


def test_key_matcher_composes_camel_and_separator_equivalence() -> None:
    matcher = tors.CompiledKeyMatcher(
        ["api_key"], split_camel_case=True, separator_equivalence=True
    )
    for key in ["x_api_key", "x-api-key", "x.api.key", "xApiKey", "apiKey", "x-apiKey"]:
        assert matcher.matching_key(key) == "api_key", key
    assert matcher.matching_key("xapikey") is None
    assert matcher.matching_key("x.api") is None

    # Pass 1 keeps matching the input as written: single-word patterns that
    # the camel pass would otherwise hide still fire.
    single = tors.CompiledKeyMatcher(
        ["apikey", "oauth"], split_camel_case=True, separator_equivalence=True
    )
    assert single.matching_key("xApiKey") == "apikey"
    assert single.matching_key("userOAuth") == "oauth"


def test_key_matcher_camel_pass_does_not_match_a_synthetic_separator_as_a_letter() -> None:
    case_sensitive = tors.CompiledKeyMatcher(
        ["ApizKey", "Other_Key"],
        separators="Z_",
        case_insensitive=False,
        split_camel_case=True,
        separator_equivalence=True,
    )
    assert case_sensitive.matching_key("xOtherKey") == "Other_Key"
    assert case_sensitive.matching_key("xApiKey") is None

    case_insensitive = tors.CompiledKeyMatcher(
        ["apizkey"],
        separators="Z_",
        case_insensitive=True,
        split_camel_case=True,
        separator_equivalence=True,
    )
    assert case_insensitive.matching_key("xApiKey") == "apizkey"

    non_separator = tors.CompiledKeyMatcher(
        ["apiqkey"],
        separators="Z_",
        case_insensitive=True,
        split_camel_case=True,
        separator_equivalence=True,
    )
    assert non_separator.matching_key("xApiKey") is None


def test_key_matcher_refuses_invalid_segmentation_options() -> None:
    with pytest.raises(ValueError, match="split_camel_case") as split_exc:
        tors.CompiledKeyMatcher(["api"], match_mode="exact", split_camel_case=True)
    assert getattr(split_exc.value, "kind", None) == "refused"

    with pytest.raises(ValueError, match="separator_equivalence") as mode_exc:
        tors.CompiledKeyMatcher(["api_key"], match_mode="substring", separator_equivalence=True)
    assert getattr(mode_exc.value, "kind", None) == "refused"

    with pytest.raises(ValueError, match="separator_equivalence") as sep_exc:
        tors.CompiledKeyMatcher(["api_key"], separator_equivalence=True, separators="")
    assert getattr(sep_exc.value, "kind", None) == "refused"

    with pytest.raises(TypeError):
        # None is refused, never coerced to a boolean.
        tors.CompiledKeyMatcher(["api"], split_camel_case=None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        tors.CompiledKeyMatcher(["api"], separator_equivalence=None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        # Neither an int nor a str coerce to a boolean.
        tors.CompiledKeyMatcher(["api"], split_camel_case=1)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        tors.CompiledKeyMatcher(["api"], separator_equivalence="yes")  # type: ignore[arg-type]


# --- Unicode simple case folding -------------------------------------------

# The documented fold pairs: Unicode 17.0.0 simple case folding
# (`CaseFolding.txt` statuses `C` and `S`) plus the `U+0130`/`U+0131` to `i`
# tailoring CPython's `re.IGNORECASE` applies. Each row is a registered key and
# a query key that matches it under `case_fold="unicode"` and not under the
# default `"ascii"`.
UNICODE_CASE_FOLD_PAIRS = [
    ("latin-long-s", "passwd", "x.pa\u017fswd"),
    ("kelvin-sign", "api_key", "x.api_\u212aey"),
    ("dotted-capital-i", "admin", "adm\u0130n"),
    ("dotless-i", "admin", "adm\u0131n"),
    ("cyrillic", "\u043f\u0430\u0440\u043e\u043b\u044c", "x.\u041f\u0410\u0420\u041e\u041b\u042c"),
    (
        "greek-final-sigma",
        "\u03ba\u03c9\u03b4\u03b9\u03ba\u03bf\u03c2",
        "x.\u039a\u03a9\u0394\u0399\u039a\u039f\u03a3",
    ),
    ("latin-extended", "caf\u00e9", "x.CAF\u00c9"),
]


@pytest.mark.parametrize(
    ("entry", "key"),
    [case[1:] for case in UNICODE_CASE_FOLD_PAIRS],
    ids=[case[0] for case in UNICODE_CASE_FOLD_PAIRS],
)
def test_key_matcher_folds_unicode_case_equivalents(entry: str, key: str) -> None:
    unicode_fold = tors.CompiledKeyMatcher([entry], case_fold="unicode")
    assert unicode_fold.matching_key(key) == entry
    assert unicode_fold.is_sensitive(key) is True
    # The default alphabet stays ASCII-only: a Unicode case equivalent is a
    # different key there.
    assert tors.CompiledKeyMatcher([entry]).matching_key(key) is None


@pytest.mark.parametrize("match_mode", ["exact", "segment", "substring"])
def test_key_matcher_unicode_fold_covers_every_match_mode(match_mode: str) -> None:
    matcher = tors.CompiledKeyMatcher(["passwd"], match_mode=match_mode, case_fold="unicode")
    key = {
        "exact": "pa\u017fswd",
        "segment": "x.pa\u017fswd",
        "substring": "zpa\u017fswdz",
    }[match_mode]
    assert matcher.matching_key(key) == "passwd"


def test_key_matcher_unicode_fold_applies_to_exact_keys_without_segmentation() -> None:
    matcher = tors.CompiledKeyMatcher(["other"], exact_keys=["api_\u212aey"], case_fold="unicode")
    assert matcher.matching_key("API_KEY") == "api_\u212aey"
    # `exact_keys` stay whole-key literals: neither camel-split nor
    # separator-canonicalized, whatever the fold alphabet.
    assert matcher.matching_key("x.api_key") is None
    literal = tors.CompiledKeyMatcher(["other"], exact_keys=["api_key"], case_fold="unicode")
    assert literal.matching_key("api-\u212aey") is None


def test_key_matcher_folds_before_recognizing_separators() -> None:
    """Separator bytes are recognized in folded coordinates, so a Unicode
    case equivalent of a separator letter separates segments."""
    matcher = tors.CompiledKeyMatcher(
        ["a_b"], separators="k_", separator_equivalence=True, case_fold="unicode"
    )
    for key in ["a_b", "aKb", "akb", "a\u212ab"]:
        assert matcher.matching_key(key) == "a_b", key
    # `k` is a letter under the default separators, so the folded `k` there
    # never separates.
    assert (
        tors.CompiledKeyMatcher(
            ["api_key"], separator_equivalence=True, case_fold="unicode"
        ).matching_key("api\u212aey")
        is None
    )


@pytest.mark.parametrize(
    ("source", "folded"),
    [
        ("\u023a", "\u2c65"),
        ("\u023e", "\u2c66"),
        ("\u212a", "k"),
        ("\u017f", "s"),
        ("\u0130", "i"),
        ("\u0131", "i"),
        ("\u1e9e", "\u00df"),
        ("\u03a9", "\u03c9"),
    ],
    ids=["grow-a", "grow-t", "kelvin", "long-s", "dotted-i", "dotless-i", "sharp-s", "omega"],
)
def test_key_matcher_unicode_fold_maps_width_changes_through_camel_pass(
    source: str, folded: str
) -> None:
    """A folded scalar inside a camel-span keeps the raw match coordinates."""
    matcher = tors.CompiledKeyMatcher(
        [f"a{folded}b_key"],
        split_camel_case=True,
        separator_equivalence=True,
        case_fold="unicode",
    )
    assert matcher.matching_key(f"xA{source}bKey") == f"a{folded}b_key"


def test_key_matcher_unicode_fold_keeps_raw_camel_boundaries() -> None:
    """Camel-case boundaries are the raw ASCII transitions, detected before
    folding: a folded non-ASCII letter is not a boundary."""
    split = tors.CompiledKeyMatcher(["passwd"], split_camel_case=True, case_fold="unicode")
    assert split.matching_key("xPa\u017fswdKey") == "passwd"
    composed = tors.CompiledKeyMatcher(
        ["api_key"], split_camel_case=True, separator_equivalence=True, case_fold="unicode"
    )
    assert composed.matching_key("xApiKey") == "api_key"
    # `\u212a` folds to `k` but is not a raw ASCII boundary, so `api_key`
    # cannot match across it while the single-word key still can.
    assert composed.matching_key("xApi\u212aey") is None
    single_word = tors.CompiledKeyMatcher(["apikey"], split_camel_case=True, case_fold="unicode")
    assert single_word.matching_key("xApi\u212aey") == "apikey"
    # With no punctuation separators, the raw camel boundary is still enough
    # to reach a Unicode-folded registration through the ASCII fast path.
    camel_only = tors.CompiledKeyMatcher(
        ["pa\u017fswd"], separators="", split_camel_case=True, case_fold="unicode"
    )
    assert camel_only.matching_key("xPasswdKey") == "pa\u017fswd"
    assert camel_only.matching_key("xPa\u017fswdKey") == "pa\u017fswd"


def test_key_matcher_unicode_fold_is_simple_not_full() -> None:
    # A 1:1 scalar fold: `ß`/`ẞ` are a case pair, but `ß` is not `ss` and
    # `ﬁ` is not `fi` (no full folding, no NFKC).
    sharp_s = tors.CompiledKeyMatcher(["\u00df"], case_fold="unicode")
    assert sharp_s.matching_key("\u1e9e") == "\u00df"
    assert (
        tors.CompiledKeyMatcher(["ss"], match_mode="substring", case_fold="unicode").matching_key(
            "pa\u00dfwd"
        )
        is None
    )
    assert (
        tors.CompiledKeyMatcher(["fi"], match_mode="substring", case_fold="unicode").matching_key(
            "\ufb01"
        )
        is None
    )


def test_key_matcher_validates_case_fold() -> None:
    assert tors.CompiledKeyMatcher(["api"], case_fold="ascii").is_sensitive("API") is True

    with pytest.raises(ValueError, match="case_fold") as unknown:
        tors.CompiledKeyMatcher(["api"], case_fold="full")  # type: ignore[arg-type]
    assert getattr(unknown.value, "kind", None) == "refused"
    assert "'ascii'" in str(unknown.value)
    assert "'unicode'" in str(unknown.value)

    with pytest.raises(ValueError, match="case_fold") as sensitive:
        tors.CompiledKeyMatcher(["api"], case_insensitive=False, case_fold="unicode")
    assert getattr(sensitive.value, "kind", None) == "refused"
    # Naming the default spelling explicitly is legal and keeps the requested
    # sensitivity.
    assert (
        tors.CompiledKeyMatcher(["Api"], case_insensitive=False, case_fold="ascii").is_sensitive(
            "api"
        )
        is False
    )

    with pytest.raises(TypeError):
        tors.CompiledKeyMatcher(["api"], case_fold=None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        tors.CompiledKeyMatcher(["api"], case_fold=1)  # type: ignore[arg-type]


def test_key_matcher_unicode_fold_matches_cpython_re_ignorecase() -> None:
    """The fold contract is "CPython's `re.IGNORECASE` equivalence classes",
    so the engine is diffed against the running interpreter's own regex
    engine instead of a restated table.

    The candidate universe is every scalar the interpreter's own case
    mappings move in either direction (`ı` is a fixed point of `str.lower`
    and still matches `i` through `str.upper`), grouped by shared lowercase
    and uppercase spellings and cross-checked against `re` one class at a
    time: a single `re.findall` over the whole universe string derives each
    class in one C-level scan, and the derived class must be exactly the
    grouping. `İ` is the one spelling no case method reports (`re` folds it
    to plain `i` where its full lowercase is `i` followed by `U+0307`), so it
    is united explicitly. One matcher then registers every class
    representative, and `matching_key` must answer that representative for
    every member: both directions at once (a missed relation answers `None`,
    a merged pair answers another class's representative).

    The reference table is UCD 17.0.0, so the diff runs over the
    interpreter's own repertoire and the table's newer mappings are pinned
    below: a 16.0.0 interpreter cannot see them, and a 17.0.0 one must agree.
    """
    universe = [
        char
        for codepoint, char in enumerate(map(chr, range(0x110000)))
        if not (0xD800 <= codepoint <= 0xDFFF)
        and (char.lower() != char or char.upper() != char)
    ]
    assert universe, "the interpreter reports no cased scalars at all"

    parent: dict[str, str] = {}

    def find(node: str) -> str:
        while parent[node] != node:
            node = parent[node]
        return node

    def unite(left: str, right: str) -> None:
        parent.setdefault(left, left)
        parent.setdefault(right, right)
        left, right = find(left), find(right)
        if left != right:
            parent[left] = right

    for char in universe:
        parent[char] = char
    for char in universe:
        unite(char, char.lower())
        unite(char, char.upper())
    unite("\u0130", "i")
    grouping: dict[str, list[str]] = {}
    for char in universe:
        grouping.setdefault(find(char), []).append(char)

    text = "".join(universe)
    group_of: dict[str, str] = {}
    representatives: list[str] = []
    for members in grouping.values():
        representative = members[0]
        derived = set(re.findall(re.escape(representative), text, re.IGNORECASE))
        assert derived == set(members), (
            representative,
            sorted(derived - set(members)),
            sorted(set(members) - derived),
        )
        representatives.append(representative)
        for char in members:
            group_of[char] = representative

    matcher = tors.CompiledKeyMatcher(
        representatives, match_mode="exact", case_fold="unicode"
    )
    # The other modes exercise the same folded automaton with different
    # boundary checks. NUL and dots cannot belong to a cased class, so their
    # framing cannot introduce a second candidate.
    substring_matcher = tors.CompiledKeyMatcher(
        representatives, match_mode="substring", case_fold="unicode"
    )
    segment_matcher = tors.CompiledKeyMatcher(
        representatives, match_mode="segment", separators=".", case_fold="unicode"
    )
    # `exact_keys` has its own folded-spelling binary search, rather than
    # using the automaton above. Diff that path over the same classes too.
    exact_matcher = tors.CompiledKeyMatcher(
        [], exact_keys=representatives, match_mode="exact", case_fold="unicode"
    )
    for char in universe:
        expected = group_of[char]
        matched = matcher.matching_key(char)
        assert matched == expected, (char, matched, expected)
        substring_matched = substring_matcher.matching_key(f"\0{char}\0")
        assert substring_matched == expected, (char, substring_matched, expected)
        segment_matched = segment_matcher.matching_key(f".{char}.")
        assert segment_matched == expected, (char, segment_matched, expected)
        exact_matched = exact_matcher.matching_key(char)
        assert exact_matched == expected, (char, exact_matched, expected)

    # This representative UCD 17.0.0 pair is after the UCD 16.0.0 that
    # CPython 3.14 carries, so the interpreter cannot see it there (both
    # scalars are unassigned) while the engine must.
    ucd_17_upper, ucd_17_lower = "\U00016ea0", "\U00016ebb"
    ucd_17 = tors.CompiledKeyMatcher([ucd_17_lower], match_mode="exact", case_fold="unicode")
    assert ucd_17.matching_key(ucd_17_upper) == ucd_17_lower
    interpreter_ucd = tuple(int(part) for part in unicodedata.unidata_version.split("."))
    if interpreter_ucd >= (17,):
        assert unicodedata.category(ucd_17_upper) != "Cn"
        assert ucd_17_upper.lower() == ucd_17_lower
    else:
        assert unicodedata.category(ucd_17_upper) == "Cn"

    # UCD 18.0.0's `U+1DF40` -> `U+1DF41` is not in the table yet.
    ucd_18 = tors.CompiledKeyMatcher(["\U0001df41"], match_mode="exact", case_fold="unicode")
    assert ucd_18.matching_key("\U0001df40") is None

def test_redactor_budgets_and_error_kinds() -> None:
    with pytest.raises(ValueError, match="max_spans") as exc_neg:
        tors.CompiledRedactor([], max_spans=-1)
    assert getattr(exc_neg.value, "kind", None) == "refused"

    with pytest.raises(ValueError, match="priority") as exc_prio:
        tors.CompiledRedactor(
            [
                {
                    "kind": "prefix",
                    "name": "p",
                    "prefixes": ["sk-"],
                    "min_tail": 4,
                    "priority": 2**100,
                }
            ]
        )
    assert "must be an int, not int" not in str(exc_prio.value)
    assert getattr(exc_prio.value, "kind", None) == "refused"

    redactor = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "p", "prefixes": ["sk-"], "min_tail": 4}],
        max_spans=0,
    )
    with pytest.raises(ValueError, match="max_spans") as exc_spans:
        redactor.scrub("sk-aaaa")
    assert getattr(exc_spans.value, "kind", None) == "span_limit_exceeded"

    with pytest.raises(ValueError, match="max_chars") as exc_neg_chars:
        redactor.scrub_folded("sk-aaaa", max_chars=-1)
    assert getattr(exc_neg_chars.value, "kind", None) == "refused"

    with pytest.raises(ValueError, match="max_chars") as exc_huge_chars:
        redactor.scrub_folded("sk-aaaa", max_chars=2**100)
    assert getattr(exc_huge_chars.value, "kind", None) == "refused"

    rule_free = tors.CompiledRedactor([])
    assert rule_free.scrub_folded("sk-aaaa", max_chars=2**32 - 1) == "sk-aaaa"
    with pytest.raises(ValueError) as exc_ceiling_chars:
        rule_free.scrub_folded("sk-aaaa", max_chars=2**32)
    assert "max_chars must be an integer in 0..=4294967295" in str(exc_ceiling_chars.value)
    assert getattr(exc_ceiling_chars.value, "kind", None) == "refused"

    with pytest.raises(ValueError, match="max_chars") as exc_char_limit:
        redactor.scrub_folded("sk-aaaa", max_chars=2)
    assert getattr(exc_char_limit.value, "kind", None) == "char_limit_exceeded"


# --- the consumer golden oracles -------------------------------------------


def taskq_redactor() -> tors.CompiledRedactor:
    """TaskQ: `_HOLD_TOKEN_RE` plus the bare auth scheme with `has_digit`."""
    return tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "hold_token",
                ["sk-", "sk_", "sk.", "pk-", "pk_", "pk.", "rk-", "rk_", "rk."],
                min_tail=7,
                tail_charset="token_dot",
            ),
            tors.Rule.context(
                "bare_auth",
                ["bearer", "basic", "token"],
                [tors.Seg.run("non_ws_delim", min=16)],
                sep_chars=" \t",
                max_sep_bytes=4,
                validator="has_digit",
            ),
        ]
    )


def warden_redactor() -> tors.CompiledRedactor:
    """Warden: `_FS_PATH_RE` with its prefix allowlist, staged after
    `log:uri_userinfo`, plus the supplemental query/libpq KV and the nine
    compliance detectors."""
    return tors.CompiledRedactor(
        [
            tors.Rule.builtin("userinfo", "log:uri_userinfo", stage=0),
            tors.Rule.segment(
                "fs_path",
                [tors.Seg.literal("/"), tors.Seg.delimited("/", "path_seg")],
                left_boundary={"exclude": {"chars": ":/0123456789"}},
                right_boundary="none",
                allow_prefixes=["/v1/", "/admin/", "/api/"],
                replace="[removed]",
                stage=1,
            ),
            tors.Rule.kv("query_creds", ["api-key", "password", "client_secret", "sharedaccesskey"],
                         anchors=["query"]),
            tors.Rule.kv(
                "conninfo_creds",
                ["pwd", "password"],
                anchors=["conninfo"],
                allow_spaces=True,
                quote_modes=["libpq_single", "double"],
            ),
            tors.Rule.context(
                "mrn",
                ["mrn", "medical record no"],
                [tors.Seg.run({"chars": MRN_CHARS}, min=6, max=10)],
            ),
            tors.Rule.context(
                "npi",
                ["npi"],
                [tors.Seg.digits(10, 10)],
                validator="us_npi_luhn",
            ),
            tors.Rule.context(
                "bank_routing",
                ["routing number"],
                [tors.Seg.digits(9, 9)],
                validator="us_aba_routing",
            ),
            tors.Rule.context(
                "passport",
                ["passport", "passport no"],
                [tors.Seg.run("upper_alnum", min=6, max=9)],
            ),
            tors.Rule.context(
                "driver_license",
                ["driver's license", "drivers license"],
                [tors.Seg.run("upper_alnum", min=6, max=10)],
            ),
            tors.Rule.context(
                "date_of_birth",
                ["dob", "date of birth"],
                [tors.Seg.run({"chars": "0123456789/-"}, min=8, max=10)],
                validator="calendar_date",
            ),
            tors.Rule.segment(
                "diagnosis_code",
                [
                    tors.Seg.run({"chars": "ABCDEFGHIJKLMNOPQRSTVWXYZ"}, min=1, max=1),
                    tors.Seg.run("digits", min=2, max=2, maximal=False),
                    tors.Seg.literal("."),
                    tors.Seg.run("upper_alnum", min=1, max=4),
                ],
            ),
            tors.Rule.segment(
                "street_address",
                [
                    tors.Seg.run("digits", min=1, max=6),
                    tors.Seg.literal(" "),
                    tors.Seg.repeat(
                        tors.Seg.run({"chars": "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                              "abcdefghijklmnopqrstuvwxyz."}, min=1),
                        min=1,
                        max=4,
                        sep=" ",
                    ),
                ],
            ),
            tors.Rule.segment(
                "coordinates",
                [
                    # Bounded: a `geo_coordinates` capture may not be both
                    # unbounded and comma-bearing (the quadratic shape
                    # compile refuses); coordinate text is short.
                    tors.Seg.run({"chars": "-0123456789."}, min=1, max=24),
                    tors.Seg.literal(", "),
                    tors.Seg.run({"chars": "-0123456789."}, min=1, max=24),
                ],
                left_boundary="word",
                right_boundary="word",
                validator="geo_coordinates",
            ),
        ]
    )


def test_taskq_golden() -> None:
    redactor = taskq_redactor()
    assert redactor.scrub("account=sk-12345678") == "account=***"
    assert redactor.scrub("ask-12345678") == "ask-12345678"
    assert redactor.scrub("approve") == "approve"
    assert redactor.scrub("Bearer tok1234567890abcdef") == "Bearer ***"
    assert redactor.scrub("token revocation-algorithm") == "token revocation-algorithm"


@pytest.mark.parametrize(
    "whitespace",
    ["\u00a0", "\u2028", "\u001c", "\u001d", "\u001e", "\u001f"],
    ids=[
        "nbsp",
        "line-separator",
        "file-separator",
        "group-separator",
        "record-separator",
        "unit-separator",
    ],
)
def test_taskq_non_ws_delim_stops_at_unicode_whitespace(whitespace: str) -> None:
    redactor = taskq_redactor()
    text = f"Bearer tok1234567890abcdef{whitespace}public"

    # Python's consumer `\\s` class includes Unicode whitespace. It is not
    # part of the credential and the public suffix must survive verbatim.
    assert redactor.scrub(text) == f"Bearer ***{whitespace}public"


def test_taskq_non_ws_delim_retains_unicode_non_whitespace() -> None:
    redactor = taskq_redactor()

    # A lossy fold must not leave a printable non-ASCII fragment outside the
    # mapped span at either credential boundary.
    for value in ["tok1234567890abcdefé", "étok1234567890abcdef"]:
        text = f"Bearer {value}"
        assert redactor.scrub(text) == "Bearer ***"
        assert redactor.scrub_folded(text, mode="ascii_printable") == "Bearer ***"


@pytest.mark.parametrize(
    ("kind", "text"),
    [("prefix", "sk-é"), ("run", "é"), ("delimited", "é")],
    ids=["prefix", "run", "delimited"],
)
def test_non_ws_delim_byte_caps_never_split_a_utf8_codepoint(kind: str, text: str) -> None:
    """A maximal byte cap backs off rather than slicing through a scalar."""

    def capped(limit: int) -> tors.CompiledRedactor:
        if kind == "prefix":
            rule = tors.Rule.prefix(
                "p", ["sk-"], min_tail=1, max_tail=limit, tail_charset="non_ws_delim"
            )
        else:
            segment = (
                tors.Seg.run("non_ws_delim", min=1, max=limit)
                if kind == "run"
                else tors.Seg.delimited(
                    ",", "non_ws_delim", min_parts=1, max_part_len=limit
                )
            )
            rule = tors.Rule.segment(
                "s", [segment], left_boundary="none", right_boundary="none"
            )
        return tors.CompiledRedactor([rule])

    # One byte ends inside U+00E9: no candidate is safe at that cap. Two bytes
    # hold the whole scalar, so the same rule matches at the next boundary.
    assert capped(1).scrub(text) == text
    assert capped(1).find_spans(text) == []
    assert capped(2).scrub(text) == "***"

    # A cap after an ASCII byte but inside the following scalar keeps the
    # whole ASCII prefix of the run, rather than rejecting or splitting it.
    backoff_text = "sk-aé" if kind == "prefix" else "aé"
    first = capped(2).find_spans(backoff_text)[0]
    assert first["end"] == len(backoff_text) - 1


def test_non_ws_delim_fixed_width_never_splits_a_utf8_codepoint() -> None:
    # A fixed-width run cannot back off to a different width.
    exact = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "exact",
                [tors.Seg.run("non_ws_delim", min=1, maximal=False)],
                left_boundary="none",
                right_boundary="none",
            )
        ]
    )
    assert exact.scrub("é") == "é"
    assert exact.find_spans("é") == []

    exact_prefix = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "p",
                ["sk-"],
                min_tail=1,
                maximal=False,
                tail_charset="non_ws_delim",
            )
        ]
    )
    assert exact_prefix.scrub("sk-é") == "sk-é"
    assert exact_prefix.find_spans("sk-é") == []


def test_warden_golden() -> None:
    redactor = warden_redactor()
    # The FS path rule preserves its allowlisted prefixes...
    assert redactor.scrub("/var/app/secret.py and /v1/chat/completions") == (
        "[removed] and /v1/chat/completions"
    )
    # ...and is staged behind the userinfo mask.
    assert redactor.scrub("https://user:pass@host/var/app/file.py") == (
        "https://user:***@host[removed]"
    )
    assert redactor.scrub("https://user:pass@host/v1/file.py") == (
        "https://user:***@host/v1/file.py"
    )
    # Supplemental `;` query KV and spaced libpq KV.
    assert redactor.scrub(
        "?api-key=k1;password=p2&client_secret=s3&sharedaccesskey=a4&ok=1"
    ) == "?api-key=***;password=***&client_secret=***&sharedaccesskey=***&ok=1"
    assert redactor.scrub('host=db pwd = \'my\'\'pass\' password = "secret"') == (
        'host=db pwd = \'***\' password = "***"'
    )
    # The compliance detectors.
    assert redactor.scrub("mrn 12345678") == "mrn ***"
    assert redactor.scrub("medical record no: AB-12345") == "medical record no: ***"
    assert redactor.scrub("mrn 123") == "mrn 123"
    assert redactor.scrub("npi: 1234567893") == "npi: ***"
    assert redactor.scrub("npi: 1234567890") == "npi: 1234567890"
    assert redactor.scrub("routing number: 021000021") == "routing number: ***"
    assert redactor.scrub("routing number: 021000022") == "routing number: 021000022"
    assert redactor.scrub("passport no: AB1234567") == "passport no: ***"
    assert redactor.scrub("driver's license # D12345678") == "driver's license # ***"
    assert redactor.scrub("DOB: 02/29/2024") == "DOB: ***"
    assert redactor.scrub("DOB: 02/29/2023") == "DOB: 02/29/2023"
    assert redactor.scrub("J45.909") == "***"
    assert redactor.scrub("U07.1") == "U07.1"
    assert redactor.scrub("123 Main Street") == "***"
    assert redactor.scrub("450 Oak Ave.") == "***"
    assert redactor.scrub("no number here") == "no number here"
    assert redactor.scrub("37.7749, -122.4194") == "***"
    assert redactor.scrub("95.1234, 10.1234") == "95.1234, 10.1234"


def test_delimited_segment_and_context_rules_preserve_spans_on_long_runs() -> None:
    fs_path = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "fs_path",
                "stage": 1,
                "left_boundary": {"exclude": {"chars": " :/0123456789"}},
                "right_boundary": "none",
                "segments": [
                    {"kind": "literal", "value": "/"},
                    {
                        "kind": "delimited",
                        "delim": "/",
                        "charset": "path_seg",
                        "min_parts": 1,
                        "max_parts": None,
                        "min_part_len": 1,
                        "max_part_len": None,
                        "trailing_delim": False,
                    },
                ],
            }
        ]
    )
    long_path = "/a" * 8000
    assert fs_path.scrub(long_path) == "***"
    assert fs_path.find_spans(long_path) == [
        {"start": 0, "end": len(long_path), "rule": "fs_path", "label": "fs_path"}
    ]

    capped = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "fs_path_capped",
                "left_boundary": {"exclude": {"chars": " :/0123456789"}},
                "right_boundary": "none",
                "segments": [
                    {"kind": "literal", "value": "/"},
                    {
                        "kind": "delimited",
                        "delim": "/",
                        "charset": "path_seg",
                        "min_parts": 1,
                        "max_parts": 2,
                    },
                ],
            }
        ]
    )
    assert [
        (s["start"], s["end"]) for s in capped.find_spans("/a/b/c/d", resolve_overlaps=False)
    ] == [
        (0, 4),
        (2, 6),
        (4, 8),
    ]
    assert capped.scrub("/a/b/c/d") == "***"

    ctx = tors.CompiledRedactor(
        [
            {
                "kind": "context",
                "name": "ctx",
                "phrases": ["a"],
                "sep_chars": "/",
                "max_sep_bytes": 1,
                "left_boundary": "none",
                "right_boundary": "none",
                "value_segments": [{"kind": "delimited", "delim": "/", "charset": "path_seg"}],
            }
        ]
    )
    long_ctx = "a/" * 16000
    assert ctx.scrub(long_ctx) == "a/***/"
    assert ctx.find_spans(long_ctx) == [
        {"start": 0, "end": len(long_ctx) - 1, "rule": "ctx", "label": "ctx"}
    ]

    # Overlapping-delimiter rule (`-` inside `token` charset with `max_part_len`):
    # stays linear and memory-bounded on long hostile `-` runs while preserving
    # exact span boundaries.
    overlap = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "dashes",
                [tors.Seg.delimited("-", "token", min_parts=2, max_part_len=4)],
            )
        ]
    )
    long_dashes = "-" * 40_000
    assert overlap.scrub(long_dashes) == "***"
    assert overlap.find_spans(long_dashes) == [
        {"start": 0, "end": len(long_dashes), "rule": "dashes", "label": "dashes"}
    ]


def test_cennan_golden() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.prefix("cennan_pat", ["wa-", "w-"], min_tail=32, tail_charset="token_dot"),
            tors.Rule.prefix("cennan_minted", ["cn-"], min_tail=56, tail_charset="token_dot"),
        ]
    )
    matcher = tors.CompiledKeyMatcher(
        ["authorization", "api_key", "session"], match_mode="segment", separators="._-"
    )
    assert matcher.is_sensitive("http.request.header.authorization") is True
    assert matcher.is_sensitive("tokenizer.version") is False
    # The skeletons carry zero-width / non-ASCII separators, so detection
    # runs on the ascii_printable fold and the ORIGINAL span is spliced.
    assert redactor.scrub_folded("w-\u200b" + "a" * 32, mode="ascii_printable") == "***"
    assert (
        redactor.scrub_folded("cn-123456\u2014789012." + "b" * 43, mode="ascii_printable")
        == "***"
    )


def test_wfa_golden() -> None:
    matcher = tors.CompiledKeyMatcher(WFA_KEYS, match_mode="segment", separators="._-")
    assert matcher.is_sensitive("http.request.header.authorization") is True
    assert matcher.is_sensitive("gen_ai.session.id") is True
    assert matcher.is_sensitive("user.email") is True
    assert matcher.is_sensitive("tokenizer.version") is False
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("pem", "secret:pem_key_truncated"),
            tors.Rule.builtin("airtable", "secret:airtable_token"),
            tors.Rule.builtin("sendgrid", "secret:sendgrid_key"),
            tors.Rule.builtin("webhook", "secret:webhook_secret"),
        ]
    )
    airtable = "pat" + "A" * 14 + "." + "0123456789abcdef" * 4
    sendgrid = "SG." + "B" * 22 + "." + "C" * 43
    webhook = "whsec_" + "D" * 32
    truncated_pem = "-----BEGIN PRIVATE KEY-----\nMIIabc\n"
    assert redactor.scrub(f"{airtable} {sendgrid} {webhook} {truncated_pem}") == (
        "*** *** *** ***"
    )


def test_pii_contact_phone_builtin_keeps_canonical_uuids_and_masks_adjacent_phones() -> None:
    """The `pii:contact_phone` builtin rule delegates to the same scrub, so
    a bounded canonical UUID stays opaque material while a domestic phone
    beside it still masks — including the all-digit UUID tail that used to
    swallow the phone after it."""
    redactor = tors.CompiledRedactor([tors.Rule.builtin("p", "pii:contact_phone")])
    uuid = "deadbeef-92db-4a47-b4e4-abcdef012345"
    assert redactor.scrub(f"{uuid} 415 555-2671") == f"{uuid} ***"
    assert redactor.scrub("id 96964210-92db-4a47-b4e4-861204680757 ok") == (
        "id 96964210-92db-4a47-b4e4-861204680757 ok"
    )


def test_pii_contact_phone_stage_leaves_a_bearer_token_whole_for_the_bearer_rule() -> None:
    """Stage 0's ``pii:contact_phone`` must not fire on a credential's bare
    digit run (no separator between digits), or its ``***`` literal would
    break the b64token run stage 1's ``log:bare_bearer`` needs to see and
    the tail would leak."""
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("phone", "pii:contact_phone", stage=0),
            tors.Rule.builtin("bearer", "log:bare_bearer", stage=1),
        ]
    )
    text = "Bearer opaque-token-1234567890abcdef"
    assert redactor.scrub(text) == "Bearer ***"
    assert redactor.find_spans(text) == [
        {"start": 7, "end": 36, "rule": "bearer", "label": "bearer"}
    ]


def test_bare_bearer_same_or_earlier_stage_protects_formatted_phone_shaped_tokens() -> None:
    """A formatted phone run inside a credential must not be replaced before
    the bearer rule can consume the whole b64token."""
    text = "Bearer opaque-token-415-555-2671abcdef"
    for bearer_stage, phone_stage in [(0, 0), (0, 1)]:
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.builtin("bearer", "log:bare_bearer", stage=bearer_stage),
                tors.Rule.builtin("phone", "pii:contact_phone", stage=phone_stage),
            ]
        )
        assert redactor.scrub(text) == "Bearer ***"
        assert redactor.find_spans(text) == [
            {"start": 7, "end": 38, "rule": "bearer", "label": "bearer"}
        ]


@pytest.mark.parametrize("cred_builtin", ["log:bare_bearer", "log:auth_headers"])
@pytest.mark.parametrize(("cred_stage", "phone_stage"), [(0, 0), (0, 1)])
def test_credential_same_or_earlier_stage_protects_plus_led_phone_tokens(
    cred_builtin: str, cred_stage: int, phone_stage: int
) -> None:
    """A credential containing a ``+``-led international phone run must be
    masked whole when the credential rule runs in the same stage as, or
    earlier than, ``pii:contact_phone``."""
    text = "Bearer abc+4155552671xyz"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("cred", cred_builtin, stage=cred_stage),
            tors.Rule.builtin("phone", "pii:contact_phone", stage=phone_stage),
        ]
    )
    assert redactor.scrub(text) == "Bearer ***"
    assert redactor.find_spans(text) == [
        {"start": 7, "end": 24, "rule": "cred", "label": "cred"}
    ]


@pytest.mark.parametrize(
    ("text", "value_start"),
    [
        ("Proxy-Authorization: Bearer abc+4155552671xyz", 28),
        ("Authorization: ApiKey abc+4155552671xyz", 22),
        ("proxy_authorization: Token abc+4155552671xyz", 27),
    ],
)
@pytest.mark.parametrize(("cred_stage", "phone_stage"), [(0, 0), (0, 1)])
def test_extended_auth_header_stage_protects_plus_led_phone_tokens(
    text: str, value_start: int, cred_stage: int, phone_stage: int
) -> None:
    """The extended header lane only frames a header name, so its staged
    pairing is pinned on header-framed credentials: ``+`` is a valid value
    byte and anchors ``pii:contact_phone``'s international matcher, so the
    credential rule must run in the same stage as, or earlier than, the
    phone rule."""
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("cred", "log:auth_headers_extended", stage=cred_stage),
            tors.Rule.builtin("phone", "pii:contact_phone", stage=phone_stage),
        ]
    )
    assert redactor.scrub(text) == text[:value_start] + "***"
    assert redactor.find_spans(text) == [
        {"start": value_start, "end": len(text), "rule": "cred", "label": "cred"}
    ]


@pytest.mark.parametrize(
    ("text", "value_start", "phone_first_expected"),
    [
        (
            "authorization=abcdefghijkl+4155552671",
            14,
            "authorization=abcdefghijkl***",
        ),
        (
            "Authorization: opaque-token-415-555-2671abcdef",
            15,
            "Authorization: opaque-token***abcdef",
        ),
    ],
)
def test_extended_auth_header_stage_protects_schemeless_opaque_tokens_with_phone_runs(
    text: str, value_start: int, phone_first_expected: str
) -> None:
    """When ``pii:contact_phone`` runs in an earlier stage than
    ``log:auth_headers_extended``, its ``***`` replacement breaks scheme-less
    opaque-token recognition and leaves the rest of the credential exposed;
    placing ``log:auth_headers_extended`` in the same or an earlier stage masks
    the whole credential."""
    phone_first = tors.CompiledRedactor(
        [
            tors.Rule.builtin("phone", "pii:contact_phone", stage=0),
            tors.Rule.builtin("cred", "log:auth_headers_extended", stage=1),
        ]
    )
    assert phone_first.scrub(text) == phone_first_expected

    for cred_stage, phone_stage in [(0, 0), (0, 1)]:
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.builtin("cred", "log:auth_headers_extended", stage=cred_stage),
                tors.Rule.builtin("phone", "pii:contact_phone", stage=phone_stage),
            ]
        )
        assert redactor.scrub(text) == text[:value_start] + "***"
        assert redactor.find_spans(text) == [
            {"start": value_start, "end": len(text), "rule": "cred", "label": "cred"}
        ]


def test_same_stage_phone_and_credential_union_covers_whole_token_regardless_of_priority() -> None:
    """Same-stage overlapping matches merge into a fail-closed union covering
    the whole credential value even when ``pii:contact_phone`` has higher
    priority than the credential rule."""
    text = "Bearer abc+4155552671xyz"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("cred", "log:bare_bearer", stage=0, priority=0),
            tors.Rule.builtin("phone", "pii:contact_phone", stage=0, priority=5),
        ]
    )
    assert redactor.scrub(text) == "Bearer ***"
    spans = redactor.find_spans(text)
    assert len(spans) == 1
    assert (spans[0]["start"], spans[0]["end"]) == (7, 24)


def test_pii_credit_card_builtin_enforces_non_alphanumeric_boundaries() -> None:
    """The `pii:credit_card` builtin rule enforces non-ASCII-alphanumeric
    boundaries per candidate group end, keeping single-token embedded runs
    intact while redacting cleanly bounded delimiter-separated groups."""
    redactor = tors.CompiledRedactor([tors.Rule.builtin("cc", "pii:credit_card")])
    commit = "commit 0f9a4111111111111111b2 merged"
    assert redactor.find_spans(commit) == []
    assert redactor.scrub(commit) is commit

    for negative in (
        "VISA4111111111111111",
        "x4111111111111111",
        "4111111111111111a",
        "4111-1111-1111-1111abc",
        "4111111111111111110a",
    ):
        assert redactor.find_spans(negative) == [], negative
        assert redactor.scrub(negative) is negative, negative

    for text, expected in (
        ("Order A123 4111 1111 1111 1111", "Order A123 ***"),
        ("VISA4102 3782 822463 10005", "VISA4102 ***"),
        ("deadbeef-4111-1111-1111-1111-cafe", "deadbeef-***-cafe"),
        ("4111 1111 1111 1111 003", "***"),
        ("4111 1111 1111 1111 003a", "*** 003a"),
        ("4111 1111 1111 1111 00px", "*** 00px"),
        ("4111 1111 1111 1111 2025", "*** 2025"),
        ("_4111111111111111_bar", "_***_bar"),
        ("卡4111-1111-1111-1111元", "卡***元"),
        ("4111-1111-1111-1111-abc", "***-abc"),
    ):
        once = redactor.scrub(text)
        assert once == expected, text
        assert redactor.scrub(once) is once, text


# --- adversarial shape -----------------------------------------------------


def test_adversarial_floods_preserve_near_misses_and_mask_matches() -> None:
    """Adversarial floods preserve every near-miss and mask the two
    bounded-match lanes without leaking a near-miss into the output.

    A quadratic scan over these shapes would need ~10^10 operations
    (seconds to minutes), so a superlinear regression surfaces as a hung
    run rather than a failed assertion; wall-clock measurement lives in
    ``benches/redactor.rs``.
    """
    redactor = warden_redactor()
    flood = (
        ("pat" * 40_000)
        + ("=" * 40_000)
        + ("::" * 20_000)
        + ("mrn " + "." * 32) * 2_000
        + ("a//b" * 20_000)
    )
    assert redactor.scrub(flood) == flood  # every near-miss is a non-match

    # The same discipline for a segment rule whose interior run is
    # unbounded: every `a` start reaches the same long run, so a
    # per-start re-walk would be quadratic.
    field = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "field",
                [tors.Seg.literal("a"), tors.Seg.run("token", min=1), tors.Seg.literal("x")],
                left_boundary="none",
                right_boundary="none",
            )
        ]
    )
    segment_flood = "a" * 200_000 + "b" * 200_000
    assert field.scrub(segment_flood) == segment_flood

    # The rejection-resume lane: a segment match its validator refuses
    # resumes one scalar in (so it cannot hide an overlapping match), which
    # must stay one bounded attempt per position — a per-start re-walk of
    # the run would be quadratic.
    card = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "card",
                [tors.Seg.run("digits", min=1), tors.Seg.literal("x")],
                left_boundary="none",
                right_boundary="none",
                validator="luhn",
            )
        ]
    )
    rejected = "1" * 200_000 + "x"
    assert card.scrub(rejected) == rejected
    folded_rejected = "1" * 200_000 + "ｘ"
    assert card.scrub_folded(folded_rejected) == folded_rejected

    # A repeated-prefix flood: every `pat` shares one long tail, so a
    # per-candidate tail walk would be quadratic.
    pats = tors.CompiledRedactor(
        [tors.Rule.prefix("pat", ["pat"], min_tail=2, tail_charset="token")]
    )
    assert pats.scrub("pat" * 25_000).startswith("***")

    # A repeated-KV-delimiter flood whose values open an unterminated
    # quote: the nested candidates union into one mask ending at the final
    # quote, so only the tail after it survives (the same at 20,000 units).
    kv_rule = tors.CompiledRedactor([tors.Rule.kv("kv", ["password"])])
    assert kv_rule.scrub("password='x " * 2_000) == "***x "

    # The anchored `kv` token walk reaches the enclosing key token once per
    # matched delimiter, so a repeated long compound prefix stays linear
    # while anchored matches resolve and near-miss framings stay untouched.
    anchored_seg = tors.CompiledRedactor(
        [tors.Rule.kv("kv", ["key"], key_match="segment", anchors=["query"])]
    )
    compound = "a" * 200 + "_key=1"
    assert anchored_seg.scrub(("?" + compound + " ") * 2_000).count("***") == 2_000
    near_miss = (" " + compound) * 2_000
    assert anchored_seg.scrub(near_miss) == near_miss

    # The rejection-resume lane in the `kv` arm: a value its validator
    # refuses is not spent, so every delimiter inside it is examined and
    # asks for the end of the run it starts in. The run memo answers those
    # in O(1); a per-delimiter re-walk of the same run is quadratic (a 4x
    # input would cost 16x time instead of 4x).
    card_kv = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "card",
                ["password"],
                key_match="substring",
                anchors=[],
                quote_modes=["unquoted"],
                validator="luhn",
            )
        ]
    )
    kv_rejected_large = "password=x:" * 80_000
    assert card_kv.scrub(kv_rejected_large) == kv_rejected_large
    assert card_kv.scrub_folded(kv_rejected_large) == kv_rejected_large


# --- large custom key lists -------------------------------------------------


def large_kv_keys() -> list[str]:
    """A large custom secret list: generated names, overlapping suffixes,
    mixed ASCII casing, and non-ASCII keys."""
    keys = [f"secret_{i:03}" for i in range(100)]
    keys += [
        "key",
        "password",
        "api_key",
        "aws_secret_access_key",
        "Api_Key",
        "clé",
        "mot_de_passe",
    ]
    return keys


@pytest.mark.parametrize("case_insensitive", [True, False])
@pytest.mark.parametrize("key_match", ["exact", "segment", "substring"])
def test_large_kv_key_list_resolves_keys_identically(
    key_match: str, case_insensitive: bool
) -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "kv",
                large_kv_keys(),
                key_match=key_match,
                anchors=[],
                quote_modes=["unquoted"],
                case_insensitive=case_insensitive,
            )
        ]
    )
    # Whole-token keys match under every mode and casing, and the longest
    # key wins even though its shorter suffixes byte-match the same text.
    assert redactor.scrub("?aws_secret_access_key=x") == "?aws_secret_access_key=***"
    assert redactor.scrub("?secret_042=y") == "?secret_042=***"
    assert redactor.scrub("?api_key=x") == "?api_key=***"
    assert redactor.scrub("?Api_Key=x") == "?Api_Key=***"
    # Key-match scoping: substring accepts a key inside a word, segment
    # needs a separator before it, exact a token boundary.
    assert redactor.scrub("?xkey=x") == (
        "?xkey=***" if key_match == "substring" else "?xkey=x"
    )
    assert redactor.scrub("?x.api_key=x") == (
        "?x.api_key=***"
        if key_match in ("segment", "substring")
        else "?x.api_key=x"
    )
    # A key sharing only a tail fragment is a match for substring alone.
    assert redactor.scrub("?skey=x") == (
        "?skey=***" if key_match == "substring" else "?skey=x"
    )
    # Casing follows the flag.
    assert redactor.scrub("?API_KEY=x") == (
        "?API_KEY=***" if case_insensitive else "?API_KEY=x"
    )
    # Non-ASCII keys match exactly; ASCII case folding never touches them.
    assert redactor.scrub("?clé=x") == "?clé=***"
    assert redactor.scrub("?CLÉ=x") == "?CLÉ=x"


@pytest.mark.parametrize(
    ("quote_modes", "text", "expected"),
    [
        (["single"], "password = 's3cret!'", "password = '***'"),
        (["double"], '{"password": "s3cret!"}', '{"password": "***"}'),
        (
            ["json_escaped"],
            ESCAPED_JSON,
            ESCAPED_JSON.replace('\\"secret\\"', '\\"***\\"'),
        ),
        (["libpq_single"], "password = 'my''pass'", "password = '***'"),
        (["unquoted"], "?password=s3cret!", "?password=***"),
    ],
    ids=["single", "double", "json_escaped", "libpq_single", "unquoted"],
)
def test_large_kv_key_list_across_quote_modes(
    quote_modes: list[str], text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "kv",
                large_kv_keys(),
                anchors=[],
                allow_spaces=True,
                quote_modes=quote_modes,
            )
        ]
    )
    assert redactor.scrub(text) == expected


@pytest.mark.parametrize(
    ("anchor", "quote_modes", "text", "expected"),
    [
        ("query", ["unquoted"], "?password=s3cret", "?password=***"),
        (
            "conninfo",
            ["unquoted"],
            "host=db password=s3cret",
            "host=db password=***",
        ),
        (
            "json",
            ["double"],
            '{"password": "s3cret"}',
            '{"password": "***"}',
        ),
        ("header", ["unquoted"], "password: s3cret\n", "password: ***\n"),
    ],
    ids=["query", "conninfo", "json", "header"],
)
def test_large_kv_key_list_across_anchors(
    anchor: str, quote_modes: list[str], text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "kv",
                large_kv_keys(),
                anchors=[anchor],
                allow_spaces=True,
                quote_modes=quote_modes,
            )
        ]
    )

    assert redactor.scrub(text) == expected


def test_large_kv_key_list_no_match_is_identity() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.kv("kv", large_kv_keys(), anchors=[], quote_modes=["unquoted"])]
    )
    # The invisible forces the folded lane rather than its ASCII shortcut;
    # both no-match paths must return the caller's original object.
    text = "?nothing=here\u200b"
    assert redactor.scrub(text) is text
    assert redactor.scrub_folded(text) is text


def test_large_kv_key_list_near_miss_flood_is_identity() -> None:
    """A 100+ key list on a delimiter-dense near-miss flood scrubs to its
    own input.

    The flood's near-miss keys end in bytes that configured keys share.
    Besides the ordinary large list, 100 realistic ``*_value`` names all
    occupy the ``e`` bucket, so this exercises a collision-heavy bucket
    rather than only the cheap empty-bucket path. The assertion pins the
    deterministic outcome; complexity measurement lives in
    ``benches/redactor.rs``."""
    keys = large_kv_keys() + [f"custom_secret_{i:03}_value" for i in range(100)]
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "kv",
                keys,
                key_match="substring",
                anchors=[],
                quote_modes=["unquoted"],
            )
        ]
    )
    line = 'user=ok {"passwore": "v", "n": 1} ?passwore=y&z='
    flood = line * 8_000
    assert redactor.scrub(flood) == flood  # every cell is a near-miss


# --- the assembled system: built-ins plus a large custom kv rule -----------


def assembled_kv_keys() -> list[str]:
    """A 100+ key custom list whose names no built-in log rule claims, so
    each lane's mask in the disjoint payload is attributable to exactly one
    rule (`client_secret` joins only in the overlap cells, where the overlap
    is the point)."""
    return [f"custom_secret_{i:03}" for i in range(100)]


def assembled_redactor() -> tors.CompiledRedactor:
    """The assembled system: the `log:oauth_tokens` and
    `log:uri_query_creds_extended` built-ins and one multi-quote-mode 100+
    key quote-preserving `kv` rule, all in a single stage."""
    return tors.CompiledRedactor(
        [
            tors.Rule.builtin("oauth", "log:oauth_tokens"),
            tors.Rule.builtin("extended", "log:uri_query_creds_extended"),
            tors.Rule.kv(
                "custom-kv",
                assembled_kv_keys(),
                anchors=[],
                allow_spaces=True,
                quote_modes=[
                    "single",
                    "double",
                    "json_escaped",
                    "libpq_single",
                    "unquoted",
                ],
                allow_exact=["REDACTED"],
                allow_prefixes=["vault:"],
                replace=tors.Replace.mask_capture("<kv>"),
            ),
        ]
    )


def test_assembled_rules_mask_disjoint_secret_shapes_across_quote_modes() -> None:
    """The full composition over one mixed payload: an escaped OAuth JSON
    value, an escaped-JSON `client_secret`, an extended query parameter, and
    custom kv keys in the JSON, repr, libpq, and escaped-JSON framings all
    mask their values while every key, framing quote, escape, and non-secret
    neighbor survives. The zero-config `scrub_log_text` chain masks the same
    payload's built-in lanes identically and leaves its custom lanes alone,
    so a caller that never builds a `CompiledRedactor` gets the same
    protection on the same shapes."""
    redactor = assembled_redactor()
    mixed = (
        r'{"access_token": "a\/b\u002fc", "custom_secret_042": "v1", "note": "ok"} '
        + r"\"client_secret\": \"x\\y\" "
        + r"\"custom_secret_011\": \"v3\" "
        + "?aws_secret_access_key=k1&ok=1 "
        + "custom_secret_003 = 'my''pass' "
        + "{'custom_secret_007': 'v2'}"
    )
    assert redactor.scrub(mixed) == (
        r'{"access_token": "***", "custom_secret_042": "<kv>", "note": "ok"} '
        + r"\"client_secret\": \"***\" "
        + r"\"custom_secret_011\": \"<kv>\" "
        + "?aws_secret_access_key=***&ok=1 "
        + "custom_secret_003 = '<kv>' "
        + "{'custom_secret_007': '<kv>'}"
    )
    # The zero-config chain masks exactly the built-in lanes of the SAME
    # payload and leaves all four custom kv lanes verbatim: the two public
    # entry points agree, and no built-in over-reaches onto a custom key.
    assert tors.scrub_log_text(mixed) == (
        r'{"access_token": "***", "custom_secret_042": "v1", "note": "ok"} '
        + r"\"client_secret\": \"***\" "
        + r"\"custom_secret_011\": \"v3\" "
        + "?aws_secret_access_key=***&ok=1 "
        + "custom_secret_003 = 'my''pass' "
        + "{'custom_secret_007': 'v2'}"
    )


def test_assembled_rules_preserve_empty_and_allowlisted_values_verbatim() -> None:
    """An empty quoted custom value and unquoted allowlisted values stay
    verbatim; when nothing else fires the caller's original string object
    comes back."""
    redactor = assembled_redactor()
    preserved = (
        r'{"custom_secret_099": ""} '
        + "custom_secret_099=REDACTED "
        + "?custom_secret_001=vault:abc123&x=1"
    )
    assert redactor.scrub(preserved) == preserved
    assert redactor.scrub(preserved) is preserved
    clean = "user action completed normally"
    assert redactor.scrub(clean) is clean


def test_assembled_overlap_kv_win_keeps_the_key_and_quotes() -> None:
    """`log:oauth_tokens` and the custom kv rule matching the same secret in
    one stage: the kv candidate's key-through-closing-quote span is the
    longer one, so it wins the cluster at equal priority, and a higher kv
    priority wins outright — in both cases the capture replacement preserves
    the key and both quotes."""
    secret_text = r'{"client_secret": "a\/b\u002fc"}'
    for kv_priority in (0, 5):
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.builtin("oauth", "log:oauth_tokens"),
                tors.Rule.builtin("extended", "log:uri_query_creds_extended"),
                tors.Rule.kv(
                    "overlap-kv",
                    assembled_kv_keys() + ["client_secret"],
                    anchors=[],
                    allow_spaces=True,
                    quote_modes=["double"],
                    priority=kv_priority,
                    replace=tors.Replace.mask_capture("<kv>"),
                ),
            ]
        )
        out = redactor.scrub(secret_text)
        assert out == '{"client_secret": "<kv>"}', f"kv priority {kv_priority}"
        # The resolved cluster is the kv rule's own span, and the kv rule
        # owns it.
        spans = redactor.find_spans(secret_text)
        assert len(spans) == 1
        assert spans[0]["rule"] == "overlap-kv"


def test_assembled_overlap_higher_priority_builtin_masks_the_whole_union() -> None:
    """When the built-in wins the same cluster via higher priority, the
    merged span grows past the built-in's inner value span, so the fail-closed
    union resolution masks the full key-through-closing-quote span: no secret
    byte and no framing quote survives."""
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("oauth", "log:oauth_tokens", priority=10),
            tors.Rule.kv(
                "overlap-kv",
                assembled_kv_keys() + ["client_secret"],
                anchors=[],
                allow_spaces=True,
                quote_modes=["double"],
            ),
        ]
    )
    secret_text = r'{"client_secret": "a\/b\u002fc"}'
    out = redactor.scrub(secret_text)
    assert out == '{"***}'
    spans = redactor.find_spans(secret_text)
    assert len(spans) == 1
    assert spans[0]["rule"] == "oauth"


# --- adversarial shapes at scale -------------------------------------------


@pytest.mark.parametrize(
    ("validator", "text", "expected"),
    [
        ("has_digit", "sk-" * 2_000 + "1", "***"),
        ("has_digit", "sk-" * 2_000, "sk-" * 2_000),
        ("geo_coordinates", "sk-" * 2_000, "sk-" * 2_000),
        ("luhn", "sk-" * 2_000, "sk-" * 2_000),
    ],
    ids=["has_digit-match", "has_digit-all-fail", "geo-all-fail", "luhn-all-fail"],
)
def test_nested_prefix_validator_family_is_exact(
    validator: str, text: str, expected: str
) -> None:
    """A nested capture family — every marker sees the same tail run — is
    answered once per sweep, not once per start: the digit-bearing tail
    scrubs and each all-fail family is identity, exactly."""
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "sk", ["sk-"], min_tail=1, left_boundary="none", validator=validator
            )
        ]
    )
    assert redactor.scrub(text) == expected


def test_nested_kv_geo_near_miss_is_identity() -> None:
    """The `kv` arm enumerates the candidates nested in a rejected value, so
    its captures are no longer disjoint: a quoted capture shares its end
    with the comma-free unquoted family inside it. One suffix pass answers
    that family; without it every nested start would re-walk the tail."""
    geo_kv = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "geo",
                ["password"],
                key_match="substring",
                anchors=[],
                quote_modes=["single", "unquoted"],
                validator="geo_coordinates",
            )
        ]
    )
    text = "password='" + "1=" * 2_000 + "'"
    assert geo_kv.scrub(text) == text


@pytest.mark.parametrize(
    "value",
    [
        "'" + "1" * 2_000 + ",0=password=x'",
        '"' + "1" * 2_000 + ',0=password=x"',
        '\\"' + "1" * 2_000 + ',0=password=x\\"',
        "\\'" + "1" * 2_000 + ",0=password=x\\'",
        # The libpq case is the doubled quote: `''` is content, not a
        # close, so the whole value is still one run.
        "'" + "1" * 2_000 + "''0,0,0=password=x'",
    ],
    ids=["single", "double", "escaped-double", "escaped-single", "libpq_single"],
)
def test_quoted_comma_bearing_kv_near_miss_is_identity(value: str) -> None:
    """A quoted `kv` capture hands the validator the inner value rather
    than a leading quote, so a comma-bearing near-miss is SCANNED instead
    of refused at byte 0. The value opens one quote run; the comma makes
    it un-sweepable, so that one scan must stay the only one — a quadratic
    shape would re-read the tail once per candidate. The out-of-range
    `lat` makes the geo scan read every digit before rejecting it, and
    the `=password=x` tail keeps the delimiter enumeration busy behind
    that one quoted value."""
    comma_geo = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "geo",
                ["password"],
                key_match="substring",
                anchors=[],
                quote_modes=[
                    "single",
                    "double",
                    "json_escaped",
                    "libpq_single",
                    "unquoted",
                ],
                validator="geo_coordinates",
            )
        ]
    )
    text = "password=" + value
    assert comma_geo.scrub(text) == text


def test_dense_report_is_exact_end_to_end() -> None:
    """One span per two bytes, so the report is as long as the input and
    every ordering/mapping step sees Theta(n) spans. The full pipeline —
    scrub, the ordered report spans, and the unresolved span list — stays
    exact."""
    dense = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "ab",
                [tors.Seg.literal("ab")],
                left_boundary="none",
                right_boundary="none",
            )
        ]
    )
    units = 2_000
    text = "ab" * units
    assert dense.scrub(text) == "***" * units
    report = dense.scrub_report(text)
    assert len(report["spans"]) == units
    assert report["spans"][-1] == {
        "start": 2 * units - 2,
        "end": 2 * units,
        "rule": "ab",
        "label": "ab",
    }
    assert len(dense.find_spans(text, resolve_overlaps=False)) == units


def test_geo_validator_refuses_a_capture_it_cannot_scan_linearly() -> None:
    """`geo_coordinates` reads a comma-separated decimal pair, which cannot
    be derived from a shared tail: a nestable capture that may be both
    unbounded and comma-bearing is refused, and every shape that stays
    linear compiles."""
    comma = {"chars": "0123456789,"}
    with pytest.raises(ValueError, match="set max_tail"):
        tors.CompiledRedactor(
            [
                tors.Rule.prefix(
                    "x",
                    ["a-"],
                    min_tail=1,
                    tail_charset=comma,
                    validator="geo_coordinates",
                )
            ]
        )
    tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "x",
                ["a-"],
                min_tail=1,
                max_tail=24,
                tail_charset=comma,
                validator="geo_coordinates",
            )
        ]
    )
    # A comma-free charset needs no bound: one suffix pass answers it.
    tors.CompiledRedactor(
        [tors.Rule.prefix("x", ["a-"], min_tail=1, validator="geo_coordinates")]
    )
    with pytest.raises(ValueError, match="give every run a max"):
        tors.CompiledRedactor(
            [
                tors.Rule.context(
                    "x",
                    ["geo"],
                    [tors.Seg.run(comma, min=1), tors.Seg.literal(","),
                     tors.Seg.run("digits", min=1)],
                    validator="geo_coordinates",
                )
            ]
        )
    tors.CompiledRedactor(
        [
            tors.Rule.context(
                "x",
                ["geo"],
                [tors.Seg.run({"chars": "0123456789, ."}, min=5, max=24)],
                validator="geo_coordinates",
            )
        ]
    )
    # Bounding only the number of parts does not bound a delimited
    # capture: one part can still consume the whole comma-bearing run.
    with pytest.raises(ValueError, match="give every run a max"):
        tors.CompiledRedactor(
            [
                tors.Rule.context(
                    "x",
                    ["geo"],
                    [
                        tors.Seg.delimited(
                            ",",
                            comma,
                            min_parts=1,
                            max_parts=1,
                            max_part_len=None,
                            capture=True,
                        )
                    ],
                    validator="geo_coordinates",
                )
            ]
        )
    # A Repeat's separator is part of its capture too. An unbounded item
    # plus a comma separator is the same nested-validation hazard even
    # when the item's own charset is comma-free.
    with pytest.raises(ValueError, match="give every run a max"):
        tors.CompiledRedactor(
            [
                tors.Rule.context(
                    "x",
                    ["geo"],
                    [
                        tors.Seg.repeat(
                            tors.Seg.run("digits", min=1),
                            min=1,
                            max=2,
                            sep=",",
                            capture=True,
                        )
                    ],
                    validator="geo_coordinates",
                )
            ]
        )
    # Context validation always sees the whole value, not just a marked
    # segment. A bounded marker cannot make an adjacent unbounded
    # comma-bearing run cheap to validate.
    with pytest.raises(ValueError, match="give every run a max"):
        tors.CompiledRedactor(
            [
                tors.Rule.context(
                    "x",
                    ["geo"],
                    [
                        tors.Seg.run(comma, min=1, max=4, capture=True),
                        tors.Seg.run(comma, min=1),
                    ],
                    validator="geo_coordinates",
                )
            ]
        )
    # A segment rule's capture is its last capture-marked segment (or the
    # whole match), and a validator-rejected match no longer consumes its
    # span, so distinct starts can share one capture end: an unbounded
    # comma-bearing capture is the same quadratic shape and is refused.
    with pytest.raises(ValueError, match="give every run a max"):
        tors.CompiledRedactor(
            [
                tors.Rule.segment(
                    "x",
                    [
                        tors.Seg.run({"chars": "0123456789"}, min=1),
                        tors.Seg.literal(", "),
                        tors.Seg.run("digits", min=1),
                    ],
                    left_boundary="none",
                    right_boundary="none",
                    validator="geo_coordinates",
                )
            ]
        )
    # Bounding the runs restores the linear shape.
    tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "x",
                [
                    tors.Seg.run({"chars": "0123456789"}, min=1, max=24),
                    tors.Seg.literal(", "),
                    tors.Seg.run("digits", min=1, max=24),
                ],
                left_boundary="none",
                right_boundary="none",
                validator="geo_coordinates",
            )
        ]
    )


def test_max_spans_counts_redactions_not_candidates() -> None:
    """`max_spans` bounds redactions, and overlapping candidates resolve
    into one: refusing on the candidate count would refuse a valid input.
    """
    two = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4)], max_spans=1
    )
    with pytest.raises(ValueError, match="max_spans"):
        two.scrub("sk-abc12345 and sk-def67890")

    # Three candidates that overlap into one union still fit the budget.
    nested = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=1, left_boundary="none")],
        max_spans=1,
    )
    assert nested.scrub("sk-sk-sk-1") == "***"
    assert len(nested.scrub_report("sk-sk-sk-1")["spans"]) == 1


@given(
    text=st.text(alphabet=st.sampled_from(["a", "b", "x", "y", "é"]), max_size=10),
    rules=st.lists(
        st.tuples(
            st.sampled_from(["a", "b", "ab", "aba", "x", "Y", "é", "aé", "éa"]),
            st.sampled_from(["", "X", "Y", "aba", "*", "é", "éx"]),
        ),
        min_size=1,
        max_size=4,
    ),
)
@settings(max_examples=500, deadline=None, derandomize=True)
def test_staged_literal_pipeline_matches_an_independent_provenance_oracle(
    text: str, rules: list[tuple[str, str]]
) -> None:
    """Overlapping literal stages agree with a simple character-provenance model.

    Each current character carries the original interval it came from. The
    oracle enumerates every overlapping literal occurrence, unions them, and
    gives every replacement character the union's whole provenance. This is
    deliberately independent of OriginMap's piece/cursor machinery.
    """
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                f"r{stage}",
                [tors.Seg.literal(literal)],
                left_boundary="none",
                right_boundary="none",
                replace=replacement,
                stage=stage,
            )
            for stage, (literal, replacement) in enumerate(rules)
        ]
    )
    current = text
    provenance = [(index, index + 1) for index in range(len(text))]
    collected: list[tuple[int, int, str]] = []
    for stage, (literal, replacement) in enumerate(rules):
        candidates = []
        at = 0
        while (found := current.find(literal, at)) != -1:
            candidates.append((found, found + len(literal)))
            at = found + 1
        resolved: list[tuple[int, int]] = []
        for start, end in candidates:
            if resolved and start < resolved[-1][1]:
                resolved[-1] = (resolved[-1][0], max(end, resolved[-1][1]))
            else:
                resolved.append((start, end))
        if not resolved:
            continue
        output_parts = []
        next_provenance = []
        cursor = 0
        for start, end in resolved:
            original_start = provenance[start][0]
            original_end = provenance[end - 1][1]
            collected.append((original_start, original_end, f"r{stage}"))
            output_parts.append(current[cursor:start])
            output_parts.append(replacement)
            next_provenance.extend(provenance[cursor:start])
            next_provenance.extend([(original_start, original_end)] * len(replacement))
            cursor = end
        output_parts.append(current[cursor:])
        next_provenance.extend(provenance[cursor:])
        current = "".join(output_parts)
        provenance = next_provenance

    expected_spans = [
        {"start": start, "end": end, "rule": rule, "label": rule}
        for start, end, rule in sorted(collected, key=lambda span: span[0])
    ]
    expected_counts: dict[str, int] = {}
    for _, _, rule in collected:
        expected_counts[rule] = expected_counts.get(rule, 0) + 1

    assert redactor.scrub(text) == current
    report = redactor.scrub_report(text)
    assert report["text"] == current
    assert report["spans"] == expected_spans
    assert report["counts"] == expected_counts
    assert redactor.find_spans(text) == expected_spans


@given(
    text=st.lists(
        st.sampled_from(["sk-", "ｓｋ－", "x", " ", "\u200b", "\u2063", "\u00ad", "\u3002", "é"]),
        max_size=30,
    ).map("".join),
    mode=st.sampled_from(
        [
            "minimal",
            "default_ignorable",
            "renderless",
            "ascii_printable",
            "nfkc_invisible",
            "nfkc_default_ignorable",
            "nfkc_renderless",
        ]
    ),
)
@settings(max_examples=500, deadline=None, derandomize=True)
def test_folded_redaction_covers_dropped_boundary_scalars(text: str, mode: str) -> None:
    """Folded redaction covers the source span, including dropped boundaries.

    Candidate detection runs directly on the public fold and the public unfold
    API supplies the kept-scalar coordinates. A redactor must additionally
    consume adjacent scalars the fold dropped: under ``ascii_printable`` those
    can be printable credential material, not just invisible formatting. The
    oracle derives that expansion independently by folding each neighbouring
    source scalar on its own. Dropping one literal rule makes the splice exact.
    """
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "marker",
                [tors.Seg.literal("sk-")],
                left_boundary="none",
                right_boundary="none",
                replace=tors.Replace.drop(),
            )
        ]
    )
    folded = tors.fold_with_offsets(text, mode=mode)
    folded_spans = redactor.find_spans(folded.text)
    original_spans = []
    for span in tors.unfold_spans(folded, folded_spans):
        start, end = span["start"], span["end"]
        while start > 0 and tors.fold_with_offsets(text[start - 1], mode=mode).text == "":
            start -= 1
        while end < len(text) and tors.fold_with_offsets(text[end], mode=mode).text == "":
            end += 1
        if original_spans and start < original_spans[-1]["end"]:
            original_spans[-1]["end"] = max(end, original_spans[-1]["end"])
        else:
            original_spans.append({"start": start, "end": end})

    expected_parts = []
    cursor = 0
    for span in original_spans:
        start, end = span["start"], span["end"]
        expected_parts.append(text[cursor:start])
        cursor = end
    expected_parts.append(text[cursor:])

    assert redactor.scrub_folded(text, mode=mode) == "".join(expected_parts)
    assert redactor.contains_folded(text, mode=mode) is bool(original_spans)


def test_builtin_secret_and_pii_rules_enforce_hyphen_left_boundary_spans() -> None:
    """Builtin secret and PII api_keys rules share the hyphen left boundary
    policy and report spans starting at the prefix head, never the hyphen."""
    aws = "AKIA" "B2C4E6G8H1J3K5M9"
    hf = "hf_" + "a" * 20
    sk_proj = "sk-proj-" + "a" * 20

    secret_redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("aws", "secret:aws_access_key"),
            tors.Rule.builtin("hf", "secret:huggingface_token"),
            tors.Rule.builtin("openai", "secret:openai_key"),
            tors.Rule.builtin("jwt", "secret:jwt_token"),
            tors.Rule.builtin("legacy", "secret:github_legacy_token"),
        ]
    )
    pii_redactor = tors.CompiledRedactor([tors.Rule.builtin("keys", "pii:api_keys")])

    for lead, token in [("-", aws), ("build-", hf), ("-", sk_proj)]:
        text = f"{lead}{token}"
        for redactor in (secret_redactor, pii_redactor):
            spans = redactor.find_spans(text)
            assert len(spans) == 1, (text, spans)
            assert (spans[0]["start"], spans[0]["end"]) == (len(lead), len(text))
            assert text[spans[0]["start"] : spans[0]["end"]] == token
            assert redactor.scrub(text) == f"{lead}***"

    for untouched in [
        f"my_{aws}",
        f"env_{hf}",
        "deploy-cn-north-1-production-service-v2",
        "project-xai-explainability-pipeline",
        "locale-sk-slovakia-translations-bundle",
        "-Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc",
        "-0123456789abcdef0123456789abcdef01234567",
    ]:
        assert secret_redactor.find_spans(untouched) == []
        assert pii_redactor.find_spans(untouched) == []


@pytest.mark.parametrize("scheme", ["Bearer", "Token", "Basic"])
def test_strict_subsumption_preserves_bare_scheme_credentials_outside_strict_frames(
    scheme: str,
) -> None:
    """Post-filter strict subsumption must not drop an uncovered bare-scheme
    companion span when a strict candidate only covers a later header frame."""
    secret = "sk-live-ABCDEF123456"
    text = f'{scheme} {secret}&Authorization:"Authorization:'
    folded_text = f'{scheme} {secret}&Auth\u200borization:"Authorization:'

    fused_plain = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    fused_allow = tors.CompiledRedactor(
        [tors.Rule.builtin("all", "log:all", allow_exact=["not-present"])]
    )
    strict_legacy = tors.CompiledRedactor(
        [
            tors.Rule.builtin("strict", "log:auth_headers_strict"),
            tors.Rule.builtin("legacy", "log:auth_headers"),
        ]
    )
    strict_default = tors.CompiledRedactor(
        [
            tors.Rule.builtin("strict", "log:auth_headers_strict"),
            tors.Rule.builtin("default", "log:default"),
        ]
    )
    strict_legacy_extended = tors.CompiledRedactor(
        [
            tors.Rule.builtin("strict", "log:auth_headers_strict"),
            tors.Rule.builtin("legacy", "log:auth_headers"),
            tors.Rule.builtin("extended", "log:auth_headers_extended"),
        ]
    )
    expanded = tors.CompiledRedactor(
        [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
    )

    for redactor in (
        fused_plain,
        fused_allow,
        strict_legacy,
        strict_default,
        strict_legacy_extended,
        expanded,
    ):
        out = redactor.scrub(text)
        assert secret not in out, (scheme, out)
        assert redactor.scrub(out) == out
        spans = redactor.find_spans(text)
        secret_start = text.index(secret)
        secret_end = secret_start + len(secret)
        assert any(s["start"] <= secret_start and s["end"] >= secret_end for s in spans), (
            scheme,
            spans,
        )

    assert fused_allow.scrub(text) == fused_plain.scrub(text)

    for sample in (text, folded_text):
        folded_out = fused_allow.scrub_folded(sample)
        assert secret not in folded_out, (scheme, sample, folded_out)
        assert fused_allow.scrub_folded(folded_out) == folded_out


@pytest.mark.parametrize("scheme", ["Bearer", "Token", "Basic"])
@pytest.mark.parametrize(
    ("text_template", "expected_template"),
    [
        (
            "Authorization: Bearer tok {scheme} {secret}",
            "Authorization: Bearer *** {scheme} ***",
        ),
        (
            "{scheme} {secret}&Authorization: Bearer tok {scheme} {secret2}",
            "{scheme} ***&Authorization: Bearer *** {scheme} ***",
        ),
    ],
    ids=["companion-after-strict-frame", "interleaved-before-and-after-strict-frame"],
)
def test_strict_subsumption_keeps_uncovered_companions_around_strict_frames(
    scheme: str, text_template: str, expected_template: str
) -> None:
    """A companion span outside a surviving strict frame's coverage must
    survive on either side of the frame."""
    secret = "sk-live-ABCDEF123456"
    second = "SECRETMARK99-ABCDEF12"
    text = text_template.format(scheme=scheme, secret=secret, secret2=second)
    expected = expected_template.format(scheme=scheme)

    for redactor in (
        tors.CompiledRedactor(
            [
                tors.Rule.builtin("strict", "log:auth_headers_strict"),
                tors.Rule.builtin("legacy", "log:auth_headers"),
            ]
        ),
        tors.CompiledRedactor(
            [tors.Rule.builtin("all", "log:all", allow_exact=["not-present"])]
        ),
        tors.CompiledRedactor(
            [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
        ),
    ):
        out = redactor.scrub(text)
        assert out == expected, (scheme, out)
        assert redactor.scrub(out) == out
        assert secret not in out
        assert second not in out


@given(
    scheme=st.sampled_from(["Bearer", "Token", "Basic"]),
    header=st.sampled_from(
        [
            "Authorization: Bearer tok",
            'Authorization: Bearer "tok"',
            'Authorization:"Authorization:',
            "Proxy-Authorization=opaque_tok",
            "Authorization: Bearer ***",
            "Authorization:",
        ]
    ),
    before=st.sampled_from(["", " ", "&", "|", ","]),
    after=st.sampled_from([" ", "&", "|", ","]),
)
@settings(max_examples=150, deadline=None)
def test_strict_subsumption_covers_bare_credentials_on_both_sides_of_frames(
    scheme: str, header: str, before: str, after: str
) -> None:
    """Strict/companion compositions cover guarded bare credentials on either
    side of every frame shape, including companions extending past a frame."""
    first = "sk-live-ABCDEF123456"
    second = "SECRETMARK99-ABCDEF12"
    text = f"{scheme} {first}{before}{header}{after}{scheme} {second}"
    legacy = tors.CompiledRedactor([tors.Rule.builtin("legacy", "log:auth_headers")])
    baseline = legacy.scrub(text)
    assume(first not in baseline and second not in baseline)
    redactors = (
        tors.CompiledRedactor(
            [
                tors.Rule.builtin("strict", "log:auth_headers_strict"),
                tors.Rule.builtin("legacy", "log:auth_headers"),
            ]
        ),
        tors.CompiledRedactor(
            [tors.Rule.builtin("all", "log:all", allow_exact=["not-present"])]
        ),
        tors.CompiledRedactor(
            [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
        ),
    )

    folded_text = text.replace("Authorization", "Auth\u200borization")
    for redactor in redactors:
        out = redactor.scrub(text)
        assert first not in out, (text, out)
        assert second not in out, (text, out)
        assert redactor.scrub(out) == out
        spans = redactor.find_spans(text)
        for secret in (first, second):
            start = text.index(secret)
            end = start + len(secret)
            assert any(s["start"] <= start and s["end"] >= end for s in spans), (
                text,
                secret,
                spans,
            )

        folded_out = redactor.scrub_folded(folded_text)
        assert first not in folded_out, (folded_text, folded_out)
        assert second not in folded_out, (folded_text, folded_out)
        assert redactor.scrub_folded(folded_out) == folded_out
        folded_spans = redactor.find_spans_folded(folded_text)
        for secret in (first, second):
            start = folded_text.index(secret)
            end = start + len(secret)
            assert any(
                s["start"] <= start and s["end"] >= end for s in folded_spans
            ), (folded_text, secret, folded_spans)


def test_uri_query_frame_does_not_leak_following_bare_credential() -> None:
    first = "sk-live-ABCDEF123456"
    second = "sk-live-ZZZZZZZZZZZZZ9"
    for scheme in ("Token", "Basic"):
        for after in (",", " "):
            text = (
                f"{scheme} {first}&Proxy-Authorization=opaque_tok"
                f"{after}{scheme} {second}"
            )
            for redactor in (
                tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")]),
                tors.CompiledRedactor(
                    [
                        tors.Rule.builtin("strict", "log:auth_headers_strict"),
                        tors.Rule.builtin("legacy", "log:auth_headers"),
                    ]
                ),
            ):
                out = redactor.scrub(text)
                assert first not in out, (scheme, after, out)
                assert second not in out, (scheme, after, out)
                assert redactor.scrub(out) == out, (scheme, after, out)


def test_companion_coverage_crosses_multiple_uri_query_frames() -> None:
    secrets = ("SECRETFIRST-ABCDEF12", "SECRETSECOND-ABCDEF12", "SECRETTHIRD-ABCDEF12")
    for separator in (",", " ", "&"):
        text = (
            f"Token {secrets[0]}&Proxy-Authorization=opaque_tok"
            f"{separator}Token {secrets[1]}&Authorization=other_opaque_tok"
            f"{separator}Basic {secrets[2]}"
        )
        for redactor in (
            tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")]),
            tors.CompiledRedactor(
                [
                    tors.Rule.builtin("strict", "log:auth_headers_strict"),
                    tors.Rule.builtin("legacy", "log:auth_headers"),
                ]
            ),
        ):
            out = redactor.scrub(text)

            for secret in secrets:
                assert secret not in out, (separator, out)
                start = text.index(secret)
                assert any(
                    span["start"] <= start and span["end"] >= start + len(secret)
                    for span in redactor.find_spans(text)
                ), (separator, secret, out)
            assert redactor.scrub(out) == out, (separator, out)


def test_companion_coverage_after_inline_frame_capacity() -> None:
    secrets = [f"SECRET{i}-ABCDEF12" for i in range(10)]
    text = f"Token {secrets[0]}" + "".join(
        f"&Proxy-Authorization=opaque_tok{i},Token {secret}"
        for i, secret in enumerate(secrets[1:], start=1)
    )
    for redactor in (
        tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")]),
        tors.CompiledRedactor(
            [
                tors.Rule.builtin("strict", "log:auth_headers_strict"),
                tors.Rule.builtin("legacy", "log:auth_headers"),
            ]
        ),
    ):
        out = redactor.scrub(text)

        for secret in secrets:
            assert secret not in out, out
        assert redactor.scrub(out) == out


def test_escaped_oauth_query_sibling_survives_api_key_composition() -> None:
    text = 'x-api-key=access_token=\\"SECRETMARK42\\"&secret2'
    expected = "x-api-key=***&secret2"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("cookies", "log:cookie_headers"),
            tors.Rule.builtin("oauth", "log:oauth_tokens"),
            tors.Rule.builtin("keys", "log:api_key_headers"),
        ]
    )

    assert tors.scrub_log_text(text, "all") == expected
    assert redactor.scrub(text) == expected
    assert "SECRETMARK42" not in redactor.scrub(text)
    assert redactor.scrub(expected) == expected


def test_exempt_outer_api_key_does_not_suppress_nested_oauth() -> None:
    text = 'x-api-key=access_token=\\"SECRETMARK42\\"&secret2'
    oauth_only = tors.CompiledRedactor(
        [tors.Rule.builtin("oauth", "log:oauth_tokens")]
    )
    expected = oauth_only.scrub(text)
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("oauth", "log:oauth_tokens"),
            tors.Rule.builtin(
                "keys",
                "log:api_key_headers",
                allow_exact=['access_token=\\"SECRETMARK42\\"'],
            ),
        ]
    )

    out = redactor.scrub(text)

    assert out == expected
    assert "SECRETMARK42" not in out
    assert redactor.scrub(out) == out


def test_query_sibling_oauth_credential_survives_nested_anchor_suppression() -> None:
    text = 'x-api-key=access_token=\\"FIRSTSECRET\\"&access_token=SECONDSECRET'
    expected = tors.scrub_log_text(text, ["api_key_headers", "oauth_tokens"])
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("oauth", "log:oauth_tokens"),
            tors.Rule.builtin("keys", "log:api_key_headers"),
        ]
    )

    out = redactor.scrub(text)

    assert out == expected
    assert "FIRSTSECRET" not in out
    assert "SECONDSECRET" not in out
    assert redactor.scrub(out) == out


def test_folded_nested_oauth_query_sibling_survives_api_key_composition() -> None:
    text = 'x-api-key=access_\u200btoken=\\"SECRETMARK42\\"&secret2'
    expected = "x-api-key=***&secret2"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("oauth", "log:oauth_tokens"),
            tors.Rule.builtin("keys", "log:api_key_headers"),
        ]
    )

    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "SECRETMARK42" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == out


def test_folded_nested_oauth_suppression_handles_deletion_gap_at_value_boundary() -> None:
    text = 'x-api-key=access_\u200btoken=\\"\u200bSECRETMARK42\\"&secret2'
    expected = "x-api-key=***&secret2"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("api", "log:api_key_headers"),
            tors.Rule.builtin("oauth", "log:oauth_tokens"),
        ]
    )

    assert redactor.scrub(text) == expected
    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "SECRETMARK42" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == out


def test_folded_nested_oauth_suppression_keeps_sibling_across_deletion_gaps() -> None:
    text = 'x-api-key\u200b=access_\u200btoken=\\"SECRETMARK42\\"&secret2'
    expected = "x-api-key\u200b=***&secret2"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("api", "log:api_key_headers"),
            tors.Rule.builtin("oauth", "log:oauth_tokens"),
        ]
    )

    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "SECRETMARK42" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == out


def test_nested_anchor_suppression_is_invariant_to_equal_end_declaration_order() -> None:
    text = 'x-api-key=access_token=\\"SECRETMARK42\\"&safe'
    expected = "x-api-key=***&safe"
    low_first = tors.CompiledRedactor(
        [
            tors.Rule.builtin("api_low", "log:api_key_headers", priority=0),
            tors.Rule.builtin("api_high", "log:api_key_headers", priority=100),
            tors.Rule.builtin("oauth", "log:oauth_tokens", priority=50),
        ]
    )
    high_first = tors.CompiledRedactor(
        [
            tors.Rule.builtin("api_high", "log:api_key_headers", priority=100),
            tors.Rule.builtin("api_low", "log:api_key_headers", priority=0),
            tors.Rule.builtin("oauth", "log:oauth_tokens", priority=50),
        ]
    )

    low_out = low_first.scrub(text)
    high_out = high_first.scrub(text)

    assert low_out == expected
    assert high_out == expected
    assert "SECRETMARK42" not in low_out
    assert low_first.find_spans(text) == high_first.find_spans(text)
    assert low_first.scrub(low_out) == low_out
    assert high_first.scrub(high_out) == high_out


def test_longer_lower_priority_survivor_does_not_shadow_higher_priority_eligible_survivor() -> None:
    text = (
        'msg Authorization: Bearer x-api-key=access_token='
        '\\"SECRETMARK42\\"&safe&more, tail'
    )
    expected = "msg Authorization: Bearer ***, tail"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("strict_low", "log:auth_headers_strict", priority=0),
            tors.Rule.builtin("api_high", "log:api_key_headers", priority=100),
            tors.Rule.builtin("oauth", "log:oauth_tokens", priority=50),
        ]
    )

    out = redactor.scrub(text)

    assert out == expected
    assert "SECRETMARK42" not in out
    assert redactor.scrub(out) == out


def test_builtin_serialized_header_arrays_support_per_element_allowlists_and_reports() -> None:
    text = '{"x-api-key": ["public-a", "secret-1", "also-ok"], "user": "ada"}'
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys",
                "log:api_key_headers",
                allow_prefixes=["public-"],
                allow_exact=["also-ok"],
            )
        ]
    )
    expected = '{"x-api-key": ["public-a", "***", "also-ok"], "user": "ada"}'
    masked = redactor.scrub(text)
    assert masked == expected
    assert "secret-1" not in masked
    assert json.loads(masked) == {
        "x-api-key": ["public-a", "***", "also-ok"],
        "user": "ada",
    }
    start = text.index("secret-1")
    reported = [
        {"start": start, "end": start + len("secret-1"), "rule": "keys", "label": "keys"}
    ]
    assert redactor.find_spans(text) == reported
    assert redactor.scrub_report(text) == {
        "text": expected,
        "counts": {"keys": 1},
        "spans": reported,
    }
    assert redactor.contains(text) is True
    assert redactor.matched_labels(text) == ["keys"]
    assert redactor.scrub(masked) == masked
    assert redactor.find_spans(masked) == []
    assert redactor.contains(masked) is False

    two_secret_text = '{"x-api-key": ["secret-1", "secret-2"], "user": "ada"}'
    tight = tors.CompiledRedactor(
        [tors.Rule.builtin("keys", "log:api_key_headers")], max_spans=1
    )
    with pytest.raises(ValueError, match="max_spans"):
        tight.scrub(two_secret_text)
    one_secret_text = '{"x-api-key": ["secret-1"], "user": "ada"}'
    assert tight.scrub(one_secret_text) == '{"x-api-key": ["***"], "user": "ada"}'


def test_builtin_serialized_header_arrays_support_custom_replacements() -> None:
    text = '{"x-api-key": ["SECRETALPHA", "SECRETBETA"], "user": "ada"}'
    for replace in (tors.Replace.literal("<redacted>"), tors.Replace.template("<{rule}>")):
        redactor = tors.CompiledRedactor(
            [tors.Rule.builtin("keys", "log:api_key_headers", replace=replace)]
        )
        masked = redactor.scrub(text)
        assert "SECRETALPHA" not in masked
        assert "SECRETBETA" not in masked
        assert json.loads(masked)["user"] == "ada"
        value = "<redacted>" if replace["mode"] == "literal" else "<keys>"
        assert json.loads(masked)["x-api-key"] == [value, value]
        assert redactor.scrub(masked) == masked

    token_redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys", "log:api_key_headers", replace=tors.Replace.token("tok")
            )
        ]
    )
    tokenized = token_redactor.scrub(text)
    expected = [
        f"tok~{digest(DEFAULT_SALT, 'SECRETALPHA')}",
        f"tok~{digest(DEFAULT_SALT, 'SECRETBETA')}",
    ]
    assert expected[0] != expected[1]
    assert json.loads(tokenized)["x-api-key"] == expected


def test_serialized_header_arrays_agree_across_all_expanded_and_reversed_stages() -> None:
    text = (
        '{"authorization": ["Bearer SECRETALPHA", "Custom SECRETBETA"], '
        '"x-api-key": ["SECRETGAMMA"], '
        '"set-cookie": ["session=SECRETDELTA; Path=/"], "user": "ada"}'
    )
    expected = (
        '{"authorization": ["Bearer ***", "***"], '
        '"x-api-key": ["***"], '
        '"set-cookie": ["***"], "user": "ada"}'
    )
    preset = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    expanded = tors.CompiledRedactor(
        [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
    )
    reversed_stages = tors.CompiledRedactor(
        [
            tors.Rule.builtin("cookie", "log:cookie_headers", stage=3),
            tors.Rule.builtin("keys", "log:api_key_headers", stage=2),
            tors.Rule.builtin("strict", "log:auth_headers_strict", stage=1),
            tors.Rule.builtin("auth", "log:auth_headers", stage=0),
        ]
    )
    for redactor in (preset, expanded, reversed_stages):
        masked = redactor.scrub(text)
        assert masked == expected
        for secret in ("SECRETALPHA", "SECRETBETA", "SECRETGAMMA", "SECRETDELTA"):
            assert secret not in masked
        assert json.loads(masked)["user"] == "ada"
        assert redactor.scrub(masked) == masked
        assert redactor.find_spans(masked) == []
    assert [
        (span["start"], span["end"]) for span in preset.find_spans(text)
    ] == [(span["start"], span["end"]) for span in expanded.find_spans(text)]


def test_folded_serialized_cookie_arrays_match_raw_scrub_and_spans() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    for text in (
        '{"set-cookie": ["session=SECRETALPHA; Path=/"], "user": "ada"}',
        '{"cookie": ["sid=1 x-api-\u200bkey: sk-SECRET123"], "user": "ada"}',
        '{"cookie": ["a=1", {"cookie": ["msg: Cookie: sid=SECRETALPHA"]}]}',
    ):
        raw = redactor.scrub(text)
        folded = redactor.scrub_folded(text, mode="nfkc_default_ignorable")
        assert folded == raw, text
        assert "SECRET" not in folded
        assert redactor.scrub_folded(folded, mode="nfkc_default_ignorable") == raw
        assert redactor.find_spans_folded(
            text, mode="nfkc_default_ignorable"
        ) == redactor.find_spans(text)
        assert redactor.find_spans_folded(
            text, mode="nfkc_default_ignorable", resolve_overlaps=False
        ) == redactor.find_spans(text, resolve_overlaps=False)


@pytest.mark.parametrize("spec", ["log:api_key_headers", "log:all"])
@pytest.mark.parametrize(
    "text",
    [
        "?api_key=***",
        "?api_key=*** rejected",
        "?api_key=\u00a0*** trailing",
        '{"url":"https://x?api_key=***"}',
        r'{"msg":"{\"url\":\"https://x?api_key=***\",\"ok\":1}"}',
        r'{"msg":"{\"url\":\"https://x?api_key=***\"}"}',
    ],
)
def test_api_key_query_fixed_point_emits_zero_spans_and_keeps_replacements(
    spec: str, text: str
) -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys", spec, replace=tors.Replace.literal("[REDACTED]")
            )
        ],
        max_spans=1,
    )

    assert redactor.scrub(text) == text
    assert redactor.find_spans(text) == []
    assert redactor.contains(text) is False
    assert redactor.matched_labels(text) == []
    report = redactor.scrub_report(text)
    assert report["text"] == text
    assert report["spans"] == []
    assert report["counts"] == {}
    assert redactor.find_spans_folded(text, mode="nfkc_default_ignorable") == []
    assert (
        redactor.scrub_folded(text, mode="nfkc_default_ignorable") == text
    )


@pytest.mark.parametrize("spec", ["log:api_key_headers", "log:all"])
def test_api_key_query_exact_allowlist_is_not_remasked_by_conninfo(
    spec: str,
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("keys", spec, allow_exact=["public-tok"])]
    )

    assert redactor.scrub("?api_key=public-tok") == "?api_key=public-tok"
    assert redactor.find_spans("?api_key=public-tok") == []
    assert redactor.contains("?api_key=public-tok") is False
    assert redactor.scrub("?api_key=secret-tok") == "?api_key=***"
    if spec == "log:all":
        assert redactor.scrub("?api_key=public-tok&password=secret") == (
            "?api_key=public-tok&password=***"
        )
    else:
        assert redactor.scrub("?api_key=public-tok&password=secret") == (
            "?api_key=public-tok&password=secret"
        )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            '{"url":"https://x?api_key=abc;password=secret", "status": 401}',
            '{"url":"https://x?api_key=***", "status": 401}',
        ),
        (
            '{"url":"https://x?api_key=tok","next":"https://y?token=secret&ok=1"}',
            '{"url":"https://x?api_key=***","next":"https://y?token=***&ok=1"}',
        ),
        (
            "curl -H 'GET https://x?api_key=tok_secret' https://y",
            "curl -H 'GET https://x?api_key=***' https://y",
        ),
        (
            "?api_key=\u00a0secret trailing",
            "?api_key=\u00a0*** trailing",
        ),
        (
            'GET https://x?api_key="a&token=secret" rejected',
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
            'GET https://x?api_key="a"SECRETMARK;password=secret", "status": 401',
            'GET https://x?api_key=***", "status": 401',
        ),
        (
            r'{"msg":"{\"url\":\"https://x?api_key=tok\",\"next\":\"https://y?token=secret&ok=1\"}"}',
            r'{"msg":"{\"url\":\"https://x?api_key=***\",\"next\":\"https://y?token=***&ok=1\"}"}',
        ),
        (
            r'{"msg":"{\"url\":\"https://x?api_key=tok\"}"}',
            r'{"msg":"{\"url\":\"https://x?api_key=***\"}"}',
        ),
    ],
)
@pytest.mark.parametrize(
    "stages",
    [
        (("keys", "log:api_key_headers", 0), ("query", "log:uri_query_creds_extended", 1)),
        (("keys", "log:api_key_headers", 1), ("query", "log:uri_query_creds_extended", 0)),
    ],
    ids=["api-key-then-query", "query-then-api-key"],
)
def test_api_key_query_conninfo_ownership_holds_across_stage_orders(
    text: str, expected: str, stages: tuple[tuple[str, str, int], ...]
) -> None:
    redactors = (
        tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")]),
        tors.CompiledRedactor(
            [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
        ),
        tors.CompiledRedactor(
            [
                tors.Rule.builtin(name, spec, stage=stage)
                for name, spec, stage in stages
            ]
        ),
    )
    for redactor in redactors:
        out = redactor.scrub(text)
        assert out == expected
        assert redactor.scrub(expected) == expected
        if "password=***" not in expected and "token=***" not in expected:
            assert redactor.find_spans(expected) == []
        if text.startswith("{"):
            assert json.loads(out) == json.loads(expected)
        else:
            assert "tok_secret" not in out
            assert "secret" not in out


def test_api_key_owned_extent_mirrors_owner_lane_on_tail_guarded_span() -> None:
    """The conninfo pass must not re-enter a span the owner lane already covers."""
    text = "?api_key=abc&Authorization: Bearer;password=secret"
    owner_only = tors.CompiledRedactor(
        [tors.Rule.builtin("keys", "log:api_key_headers")]
    )
    start = text.index("abc")
    assert owner_only.find_spans(text) == [
        {"start": start, "end": len(text), "rule": "keys", "label": "keys"}
    ]

    composed = tors.CompiledRedactor(
        [
            tors.Rule.builtin("keys", "log:api_key_headers"),
            tors.Rule.builtin(
                "lp", "log:libpq_conninfo_creds", priority=10, replace="[LIB]"
            ),
        ]
    )
    assert composed.scrub(text) == "?api_key=***"
    assert [span["rule"] for span in composed.find_spans(text)] == ["keys"]
    assert composed.matched_labels(text) == ["keys"]


@pytest.mark.parametrize("replacement", ["REDACTED", "[REDACTED]"])
def test_cross_stage_filtered_api_key_owner_replacement_is_not_remasked(
    replacement: str,
) -> None:
    """A later-stage conninfo fallback must not re-mask an earlier owner's replacement."""
    text = "GET https://x?api_key=other"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys",
                "log:api_key_headers",
                allow_prefixes=["sk-"],
                replace=replacement,
                stage=0,
            ),
            tors.Rule.builtin("query", "log:uri_query_creds_extended", stage=1),
        ],
        max_rounds=2,
    )
    expected = f"GET https://x?api_key={replacement}"
    assert redactor.scrub(text) == expected
    assert redactor.scrub(expected) == expected
    assert redactor.scrub_folded(text) == expected
    assert redactor.scrub_folded(expected) == expected
    assert redactor.scrub_report(text)["counts"] == {"keys": 1}


@pytest.mark.parametrize("replacement", [tors.Replace.drop(), tors.Replace.token("tok")])
def test_cross_stage_filtered_api_key_owner_drop_and_token_are_not_remasked(
    replacement: dict[str, Any],
) -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys",
                "log:api_key_headers",
                allow_prefixes=["sk-"],
                replace=replacement,
                stage=0,
            ),
            tors.Rule.builtin("query", "log:uri_query_creds_extended", stage=1),
        ],
        max_rounds=1 if replacement == tors.Replace.token("tok") else 2,
    )
    text = "GET https://x?api_key=other"

    out = redactor.scrub(text)

    if replacement == tors.Replace.drop():
        assert out == "GET https://x?api_key="
        assert redactor.scrub(out) == out
        assert redactor.scrub_folded(out) == out
    else:
        assert out.startswith("GET https://x?api_key=tok~")
        assert "***" not in out
        assert redactor.scrub(out).startswith("GET https://x?api_key=tok~")
    assert redactor.scrub_report(text)["counts"] == {"keys": 1}


def test_exempt_api_key_suffix_after_a_preserved_prefix_still_falls_back() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys",
                "log:api_key_headers",
                allow_exact=["Bearer 1234567890"],
                stage=0,
            ),
            tors.Rule.builtin("query", "log:uri_query_creds_extended", stage=1),
        ]
    )
    text = "GET https://x?api_key=github~0123456789ab Bearer 1234567890"

    assert redactor.scrub(text) == "GET https://x?api_key=github~0123456789ab ***"


def test_allowlisted_api_key_composition_preserves_quoted_correlation_token() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys", "log:api_key_headers", allow_prefixes=["sk-"], stage=0
            ),
            tors.Rule.builtin("query", "log:uri_query_creds_extended", stage=1),
        ]
    )
    text = 'GET https://x?api_key="github~0123456789ab"'

    assert redactor.scrub(text) == text


def test_lone_allowlisted_api_key_owner_keeps_owner_spans_without_fallback() -> None:
    allowlisted = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys", "log:api_key_headers", allow_prefixes=["sk-"]
            )
        ],
        max_spans=1,
    )
    allowed = "GET https://x?api_key=sk-REALSECRET"
    assert allowlisted.scrub(allowed) == allowed
    assert allowlisted.find_spans(allowed) == []

    masked = "GET https://x?api_key=other_secret"
    masked_out = allowlisted.scrub(masked)
    assert masked_out == "GET https://x?api_key=***"
    assert "other_secret" not in masked_out
    secret_start = masked.index("other_secret")
    assert allowlisted.find_spans(masked) == [
        {
            "start": secret_start,
            "end": secret_start + len("other_secret"),
            "rule": "keys",
            "label": "keys",
        }
    ]

    canonical = "GET https://x?api_key=***"
    assert allowlisted.scrub(canonical) == canonical
    assert allowlisted.find_spans(canonical) == []
    with pytest.raises(ValueError, match="max_spans"):
        allowlisted.scrub("GET https://x?api_key=one&api_key=two")

    unfiltered = tors.CompiledRedactor(
        [tors.Rule.builtin("all", "log:all")], max_spans=1
    )
    assert unfiltered.scrub(canonical) == canonical
    assert unfiltered.find_spans(canonical) == []
    with pytest.raises(ValueError, match="max_spans"):
        unfiltered.scrub("GET https://x?api_key=one&api_key=two")

    composed = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys", "log:api_key_headers", allow_prefixes=["sk-"]
            ),
            tors.Rule.builtin("query", "log:uri_query_creds_extended"),
        ]
    )
    assert composed.scrub(allowed) == "GET https://x?api_key=***"
    assert composed.find_spans(canonical) == []
    assert composed.scrub(canonical) == canonical


def test_allowlisted_api_key_owner_does_not_hide_extended_query_match() -> None:
    allowlisted = tors.CompiledRedactor(
        [
            tors.Rule.builtin("query", "log:uri_query_creds_extended"),
            tors.Rule.builtin(
                "keys", "log:api_key_headers", allow_prefixes=["sk-"]
            ),
        ]
    )
    text = "GET https://x?api_key=sk-REALSECRET"
    out = allowlisted.scrub(text)
    assert out == "GET https://x?api_key=***"
    assert "sk-REALSECRET" not in out
    assert allowlisted.scrub(out) == out
    secret_start = text.index("sk-REALSECRET")
    expected_spans = [
        {
            "start": secret_start,
            "end": secret_start + len("sk-REALSECRET"),
            "rule": "query",
            "label": "query",
        }
    ]
    assert allowlisted.find_spans(text) == expected_spans
    assert allowlisted.find_spans(text, resolve_overlaps=False) == expected_spans
    assert allowlisted.scrub_report(text) == {
        "text": out,
        "counts": {"query": 1},
        "spans": expected_spans,
    }
    assert allowlisted.contains(text) is True
    assert allowlisted.matched_labels(text) == ["query"]

    # Non-allowlisted control: api_key_headers still owns and masks the value
    # while keeping JSON framing intact.
    non_allowlisted_in = '{"url":"https://x?api_key=other_secret", "status": 401}'
    non_allowlisted_out = allowlisted.scrub(non_allowlisted_in)
    assert non_allowlisted_out == '{"url":"https://x?api_key=***", "status": 401}'
    assert json.loads(non_allowlisted_out) == {
        "url": "https://x?api_key=***",
        "status": 401,
    }
    assert allowlisted.scrub(non_allowlisted_out) == non_allowlisted_out
    owner_start = non_allowlisted_in.index("other_secret")
    owner_spans = [
        {
            "start": owner_start,
            "end": owner_start + len("other_secret"),
            "rule": "keys",
            "label": "keys",
        }
    ]
    assert allowlisted.find_spans(non_allowlisted_in) == owner_spans
    assert allowlisted.find_spans(non_allowlisted_in, resolve_overlaps=False) == owner_spans
    assert allowlisted.matched_labels(non_allowlisted_in) == ["keys"]

    # Canonical fixed-point control: active api_key_headers preserves borrowed
    # zero-span behavior on already-masked ?api_key=***.
    canonical = "GET https://x?api_key=***"
    for redactor in (
        tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")]),
        tors.CompiledRedactor(
            [
                tors.Rule.builtin("query", "log:uri_query_creds_extended"),
                tors.Rule.builtin("keys", "log:api_key_headers"),
            ]
        ),
        allowlisted,
    ):
        assert redactor.scrub(canonical) is canonical
        assert redactor.find_spans(canonical) == []

    # Both stage orders preserve the owner-shaped quoted value and diagnostics.
    for allow_kwargs in (
        {"allow_prefixes": ["sk-"]},
        {"allow_exact": ["sk-REALSECRET"]},
    ):
        for query_stage, keys_stage in ((0, 1), (1, 0)):
            redactor = tors.CompiledRedactor(
                [
                    tors.Rule.builtin(
                        "query", "log:uri_query_creds_extended", stage=query_stage
                    ),
                    tors.Rule.builtin(
                        "keys",
                        "log:api_key_headers",
                        stage=keys_stage,
                        **allow_kwargs,
                    ),
                ]
            )
            for text, expected in (
                (
                    'GET https://x?api_key="tok", retrying',
                    'GET https://x?api_key="***", retrying',
                ),
                (
                    'GET https://x?api_key="tok" rejected',
                    'GET https://x?api_key="***" rejected',
                ),
                (
                    "GET https://x?api_key=***",
                    "GET https://x?api_key=***",
                ),
            ):
                out = redactor.scrub(text)
                assert out == expected, (allow_kwargs, query_stage, text, out)
                assert redactor.scrub(out) == out
            folded_in = "GET https://x?api_key=sk-REALSECRET"
            folded_out = redactor.scrub_folded(folded_in)
            assert "sk-REALSECRET" not in folded_out
            assert redactor.scrub_folded(folded_out) == folded_out

    for rule_name in ("log:uri_query_creds_extended", "log:uri_query_creds_bare"):
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.builtin("query", rule_name),
                tors.Rule.builtin(
                    "keys", "log:api_key_headers", allow_prefixes=["sk-"]
                ),
            ]
        )
        out = redactor.scrub("GET https://x?api_key=sk-REALSECRET")
        assert out == "GET https://x?api_key=***", (rule_name, out)
        assert redactor.scrub(out) == out


def test_filtered_api_key_owner_does_not_hide_nested_libpq_credential() -> None:
    text = '{"url":"https://x?api_key=sk-abc;password=secret", "status": 401}'
    expected = '{"url":"https://x?api_key=sk-abc;password=***", "status": 401}'
    secret_start = text.index("secret")
    expected_spans = [
        {
            "start": secret_start,
            "end": secret_start + len("secret"),
            "rule": "conninfo",
            "label": "conninfo",
        }
    ]
    for filter_kwargs in (
        {"allow_prefixes": ["sk-"]},
        {"allow_exact": ["sk-abc;password=secret"]},
    ):
        # An exact exemption judges the current stage's candidate text, so a
        # preceding nested redaction intentionally changes that text. Exercise
        # its original-candidate contract in one stage; a prefix exemption is
        # stable across both stage orders.
        stage_orders = ((0, 0),) if "allow_exact" in filter_kwargs else ((0, 1), (1, 0))
        for conninfo_stage, keys_stage in stage_orders:
            redactor = tors.CompiledRedactor(
                [
                    tors.Rule.builtin("conninfo", "log:libpq_conninfo_creds", stage=conninfo_stage),
                    tors.Rule.builtin(
                        "keys",
                        "log:api_key_headers",
                        stage=keys_stage,
                        **filter_kwargs,
                    ),
                ]
            )

            out = redactor.scrub(text)

            assert out == expected, (filter_kwargs, conninfo_stage, out)
            assert json.loads(out) == json.loads(expected)
            if "allow_exact" not in filter_kwargs:
                assert redactor.scrub(out) == out
            assert redactor.find_spans(text) == expected_spans
            assert redactor.find_spans(text, resolve_overlaps=False) == expected_spans
            assert redactor.scrub_report(text) == {
                "text": expected,
                "counts": {"conninfo": 1},
                "spans": expected_spans,
            }
            assert redactor.contains(text) is True
            assert redactor.matched_labels(text) == ["conninfo"]
            assert redactor.scrub_folded(text) == expected
            assert redactor.find_spans_folded(text) == expected_spans
            assert redactor.find_spans_folded(text, resolve_overlaps=False) == expected_spans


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
def test_json_shaped_conninfo_tails_are_single_pass_fixed_points(
    text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])

    out = redactor.scrub(text)

    assert out == expected
    assert "secret2" not in out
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
def test_compact_json_conninfo_siblings_preserve_valid_json_in_compiled_redactor(
    text: str, expected: str
) -> None:
    for redactor in (
        tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")]),
        tors.CompiledRedactor(
            [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
        ),
    ):
        out = redactor.scrub(text)
        assert json.loads(out) == json.loads(expected)
        assert 'api_key=tok"' not in out
        assert '=secret"' not in out
        assert '=secret2"' not in out
        assert out == expected
        assert redactor.scrub(out) == out


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("?api_key=secret\u200b rejected", "?api_key=*** rejected"),
        ("?api_key=\u200bsecret rejected", "?api_key=*** rejected"),
        ("?api_key=secret\u200b&next=1", "?api_key=***&next=1"),
        ("?api_key=***\u200b rejected", "?api_key=*** rejected"),
    ],
)
def test_folded_api_key_query_preserves_raw_shadow_monotonicity(
    text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])

    raw = redactor.scrub(text)
    folded = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert raw == expected
    assert folded == expected
    assert "secret" not in folded
    assert redactor.scrub_folded(folded, mode="nfkc_default_ignorable") == expected


def test_folded_confirmation_preserves_carried_raw_owner_claims() -> None:
    text = "?api_key=other&pass\u200bword=secret&T"
    specs = [
        tors.Rule.builtin(
            "keys",
            "log:api_key_headers",
            allow_prefixes=["sk-"],
            replace="sk-REDACTED",
            stage=0,
        ),
        tors.Rule.builtin("q", "log:uri_query_creds_extended", stage=1),
        tors.Rule.literals("spawn", ["T"], replace="?password=secret", stage=2),
    ]
    expected = "?api_key=***&pass\u200bword=***&?password=***"

    converged = tors.CompiledRedactor(specs, max_rounds=3)
    assert converged.scrub_folded(text, mode="nfkc_default_ignorable") == expected

    budgeted = tors.CompiledRedactor(specs, max_rounds=2)
    assert budgeted.scrub_folded(text, mode="nfkc_default_ignorable") == expected
    assert budgeted.scrub_folded(expected, mode="nfkc_default_ignorable") == expected

    one_round = tors.CompiledRedactor(specs, max_rounds=1)
    assert one_round.scrub_folded(text, mode="nfkc_default_ignorable") != expected

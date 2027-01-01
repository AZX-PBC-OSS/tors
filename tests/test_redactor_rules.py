"""``tors.CompiledRedactor`` rule kinds: prefix, segment, context, key-value.

The declarative mapping schema is pinned by observable output: marker and
bounded-tail selection, segment separators, trigger/separator/value context
frames, quote framing and escaped-quote escape parity, unquoted-value
replacements, validators and allowlists that read the unquoted value, and
anchors evaluated at the enclosing key token start — surviving folding and
reporting.
"""

from __future__ import annotations

import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import tors
from redactor_support import DEFAULT_SALT, ESCAPED_JSON, digest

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

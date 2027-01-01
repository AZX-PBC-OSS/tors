"""Large custom kv key lists: generated names with overlapping suffixes,
mixed ASCII casing, and non-ASCII keys.

Pinned by observable output: identical key resolution across match modes
and casings, behaviour across quote modes and anchors, identity when
nothing matches, and identity under a near-miss flood.
"""

from __future__ import annotations

import pytest

import tors
from redactor_support import ESCAPED_JSON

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



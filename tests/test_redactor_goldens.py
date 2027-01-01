"""Parity with the four consumer oracles this engine exists to replace
(TaskQ, Warden, Cennan, WFA), transcribed from their Python ``re`` chains
into the engine's vocabulary with no ``re`` anywhere: each golden is the
consumer's own documented input/output shape, so the test proves the
engine can express what the hand-rolled pipelines express.

Pinned by observable output: the TaskQ, Warden, Cennan, and WFA goldens,
unicode-whitespace delimiter edges that never split a UTF-8 codepoint,
delimited segments and context rules preserving spans on long runs, the
contact-phone builtin keeping canonical UUIDs and masking adjacent phones,
bearer and credential stages protecting phone-shaped tokens from the same
or earlier stage, extended auth header stages protecting schemeless opaque
tokens with phone runs, the same-stage phone and credential union covering
the whole token regardless of priority, and the credit-card builtin
enforcing non-alphanumeric boundaries.
"""

from __future__ import annotations

import pytest

import tors
from redactor_support import WFA_KEYS, warden_redactor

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



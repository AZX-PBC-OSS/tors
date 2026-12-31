"""Independent contract invariants, sweep predicates, and timing cells for ``tors.scrub_log_text``.

This module keeps the public contract pins, model-free claim and frame
properties, documented literal regressions, the empty-rule identity corpus,
and the three exhaustive sweep predicates with exact executed and claiming
cell counts. Its timing cells hold calling-thread CPU ceilings and growth
pins for the linear-scan shapes. Shared cross-surface literals live in
``tests/contracts/redaction``; the broad generated contract properties live in
``tests/test_scrub_properties.py``.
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

import tors
from loop_harness import first_clean_ratio, min_thread_cpu_ms, min_thread_cpu_pair_ms
from reference import scrub_corpus
from scrub_support import (
    API_KEY_HEADER_NAMES,
    AUTH_HEADER_NAMES,
    OAUTH_KEY_NAMES,
    assert_fixed_point,
    assert_one_round_stable,
    assert_span_splice,
    one_round_redactor,
)

DOCUMENTED_LOG_RULES_DEFAULT: tuple[str, ...] = (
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
DOCUMENTED_LOG_RULES_ALL: tuple[str, ...] = DOCUMENTED_LOG_RULES_DEFAULT + (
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
DOCUMENTED_AUTH_HEADER_SCHEMES: tuple[str, ...] = (
    "AWS4-HMAC-SHA256",
    "SCRAM-SHA-256",
    "PrivateToken",
    "SCRAM-SHA-1",
    "Concealed",
    "Negotiate",
    "Bearer",
    "Digest",
    "ApiKey",
    "Mutual",
    "OAuth",
    "Basic",
    "Token",
    "vapid",
    "DPoP",
    "GNAP",
    "HOBA",
    "NTLM",
    "Hawk",
)


@functools.cache
def _compiled_for_rules(rules: tuple[str, ...] | None) -> tors.CompiledRedactor:
    if rules is None:
        return tors.CompiledRedactor([tors.Rule.builtin("default", "log:default")])
    return tors.CompiledRedactor(
        [tors.Rule.builtin(name, f"log:{name}") for name in rules]
    )


def _span_intervals(
    text: str, rules: tuple[str, ...] | None
) -> list[tuple[int, int]]:
    return [
        (span["start"], span["end"])
        for span in _compiled_for_rules(tuple(rules) if rules is not None else None)
        .find_spans(text)
    ]


def _mask_cover_is_monotonic(
    text: str,
    lower: tuple[str, ...] | None,
    upper: tuple[str, ...] | None,
) -> bool:
    upper_spans = _span_intervals(text, upper)
    return all(
        any(
            upper_start <= start and end <= upper_end
            for upper_start, upper_end in upper_spans
        )
        for start, end in _span_intervals(text, lower)
    )


_PREVIEW_LIMIT = 160  # chars of each value a failure message may quote


def _preview_text(text: str) -> str:
    """A bounded preview for a failure message: generated inputs can be large,
    so an unbounded dump would bury the rest of a CI log."""
    return (
        text
        if len(text) <= _PREVIEW_LIMIT
        else text[: _PREVIEW_LIMIT - 3] + "..."
    )


def _case_label(lane: str, case: int, text: str) -> str:
    """A one-line case identifier for a collapsed loop's failure message: the
    lane, the case index and a bounded preview of the input."""
    return f"lane={lane} case-{case} len={len(text)} text={_preview_text(text)!r}"


class TestPublishedContractPins:
    def test_the_canonical_rule_name_order_is_pinned(self) -> None:
        # The published name order, independent of the caller's selection
        # order. Application order is separate: the userinfo pass
        # (widest-mode-wins) runs first even though its opt-in widest-mode name
        # is appended after the default rules.
        assert tuple(tors.LOG_RULES_DEFAULT) == DOCUMENTED_LOG_RULES_DEFAULT
        assert tuple(tors.LOG_RULES_ALL) == DOCUMENTED_LOG_RULES_ALL
        assert tuple(tors.LOG_RULES_ALL[: len(DOCUMENTED_LOG_RULES_DEFAULT)]) == (
            DOCUMENTED_LOG_RULES_DEFAULT
        )
        assert set(DOCUMENTED_LOG_RULES_DEFAULT) < set(DOCUMENTED_LOG_RULES_ALL)

    def test_the_published_presets_match_the_documented_rule_tuples(self) -> None:
        sample = "Authorization: Bearer X-Authorization: Basic secret123"
        assert tors.scrub_log_text(sample, "default") == tors.scrub_log_text(
            sample, tors.LOG_RULES_DEFAULT
        )
        assert tors.scrub_log_text(sample, "all") == tors.scrub_log_text(
            sample, tors.LOG_RULES_ALL
        )
        truncated_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIB"
        assert tors.scrub_log_text(truncated_pem, "default") == truncated_pem
        assert tors.scrub_log_text(truncated_pem, "all") == "***"

    def test_the_published_scheme_table_is_pinned(self) -> None:
        assert tuple(tors.AUTH_HEADER_SCHEMES) == DOCUMENTED_AUTH_HEADER_SCHEMES
        assert len(set(tors.AUTH_HEADER_SCHEMES)) == len(tors.AUTH_HEADER_SCHEMES)
        lengths = [len(name) for name in tors.AUTH_HEADER_SCHEMES]
        assert lengths == sorted(lengths, reverse=True), "longest first"


# --- classification pins: the two CPython-re-vs-Rust-std seams ----------------------
#
# Lane split: the default pytest corpus runs per-PR (`-m "not timing and not
# sweep"`); the 67,200-cell exhaustive sweep lane (`-m sweep`, 3.12 leg only)
# and the timing lane (`-m timing`, 3.12 leg only) are nightly/once-per-push,
# not per-PR. Headline cell counts name their lane, never a combined total.
PINNED_RUSTC = "1.100"
PINNED_UNIDATA = "16.0.0"


class TestClassificationPins:
    def test_word_demote_toolchain_pins(self) -> None:
        """H1 tripwire: WORD_DEMOTE_RANGES was generated against rustc
        1.98.1 + UCD 16.0.0 (CPython 3.14). A toolchain/UCD jump that moves
        the recomputed ranges is a deliberate re-sync: rerun tools/enum.rs +
        tools/gen_word_demote_table.py and update the pins here, the script,
        and the table together, never a silent edit."""
        import unicodedata

        running = unicodedata.unidata_version

        def _version_tuple(v: str) -> tuple[int, ...]:
            return tuple(int(p) for p in v.split("."))

        if _version_tuple(running) < _version_tuple(PINNED_UNIDATA):
            pytest.skip(
                f"toolchain pin leg requires UCD {PINNED_UNIDATA}+; running {running}"
            )

        assert unicodedata.unidata_version == PINNED_UNIDATA, (
            f"UCD drift: running {unicodedata.unidata_version} vs pinned "
            f"{PINNED_UNIDATA}: rerun tools/gen_word_demote_table.py; if the "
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
            # The rustc version pin is advisory: runner images update rustc
            # between runs. The CONTRACT is the CONTENT: regenerate with the
            # running rustc and demand the identical table; a moved range set
            # is the re-sync signal, a match is the tripwire passing.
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
        """H2: pin the whole \\s seam, not just the spot checks: over every
        codepoint, CPython ``re`` ``\\s`` agrees with ``str.isspace`` (which
        is what the Rust ``is_python_space`` closes over: White_Space +
        U+001C..U+001F). Any UCD change that moves this equivalence is a
        re-sync, not a silent pass."""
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
        ``\\s`` for the chain (and ``str.isspace``), the chars Rust's
        ``is_whitespace`` misses and ``is_python_space`` adds back."""
        pat = re.compile(r"\s")
        for cp in range(0x1C, 0x20):
            ch = chr(cp)
            assert pat.match(ch) is not None and ch.isspace(), hex(cp)


# --- boundary identity samples: representative shapes from every redaction domain ---

_AWS_ID = "AKIA" "B2C4E6G8H1J3K5M9"

_BOUNDARY_IDENTITY_SAMPLES: list[str] = [
    "duplicate key\nDETAIL:  Key (id)=(9) exists.",
    "PostgresError('msg\\nDETAIL:  Key (id)=(9) exists.')",
    "    +   | DETAIL: row-848",
    "postgresql://worker:hunter2@db/prod",
    "postgresql://user:p@ss@host/db",
    "postgresql://user:pass@host/path/alice@example.com",
    "a://u\x1cv:pw@h",
    "?password=x&passphrase=y&passwd=z&pwd=w",
    "host=db PASSWORD='hun ter2'",
    "?password='a\\'b'&x=1",
    "?access_token=a1&x=1",
    "?sig=abc&x=1",
    "postgresql://worker:S3cr3t@db/prod?password=fallback",
    "x://u:p&pwd=a/b&x@h",
    "https://user@example.com:443",
    "Authorization: Bearer abc.def-123",
    r'Authorization: Digest username="Mufasa", realm="x"',
    "Bearer status-secret",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHc0FK",
    "Cookie: sid=abc; theme=dark",
    '{"Cookie": "sid=abc; b=2", "ok": 1}',
    _AWS_ID,
    "-----BEGIN RSA PRIVATE KEY-----\naaa\n-----END RSA PRIVATE KEY-----",
    "no rules fire here at all",
    "",
    "\n",
]


def _assert_identity_result(case: int, text: str, got: str) -> None:
    label = _case_label("rules=[]", case, text)
    if got != text:
        raise AssertionError(f"{label} got={_preview_text(got)!r}")


class TestCorpusIdentityAndDiagnostics:
    def test_empty_rules_lane_is_the_identity(self) -> None:
        for case, text in enumerate(_BOUNDARY_IDENTITY_SAMPLES):
            _assert_identity_result(case, text, tors.scrub_log_text(text, []))

    def test_corpus_failures_retain_case_identity(self) -> None:
        with pytest.raises(AssertionError) as miss:
            _assert_identity_result(0, _BOUNDARY_IDENTITY_SAMPLES[0], "wrong")
        message = str(miss.value)
        assert _case_label("rules=[]", 0, _BOUNDARY_IDENTITY_SAMPLES[0]) in message
        assert "wrong" in message
        assert "duplicate key" in message

    def test_corpus_failures_bound_large_input_previews(self) -> None:
        large_text = "DETAIL:" + "x" * 10_000
        with pytest.raises(AssertionError) as miss:
            _assert_identity_result(0, large_text, "wrong")
        message = str(miss.value)
        assert large_text not in message
        assert len(message) < 1_000
        assert "..." in message

    def test_scrub_corpus_masks_planted_credentials_and_is_a_fixed_point(self) -> None:
        for size in (1024, 100 * 1024, 1024 * 1024):
            text = scrub_corpus(size)
            got = assert_fixed_point(text)
            for canary in ("S3cr3t-x9", "fallback", "customer-4417-a3f2"):
                assert canary in text, (size, canary)
                assert canary not in got, (size, canary)
            assert tors.scrub_log_text(text, []) == text


# --- independent auth-lane properties and documented literal regressions ------------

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


class TestAuthLaneProperties:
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
                text,
                ("auth_headers", "auth_headers_strict"),
                tuple(tors.LOG_RULES_ALL),
            ), text

    def test_unknown_scheme_credential_literal_and_span_pins(self) -> None:
        text = "Authorization: CustomScheme token=SECRETMARK42"
        for rules in (
            ("auth_headers_extended",),
            ("auth_headers", "auth_headers_extended"),
            ("auth_headers", "bare_bearer"),
            ("auth_headers", "bare_bearer", "auth_headers_extended"),
            ("auth_headers_extended", "jwt_tokens"),
            ("auth_headers", "cookie_headers"),
            ("auth_headers", "api_key_headers"),
            ("auth_headers", "oauth_tokens"),
            ("auth_headers_extended", "cookie_headers"),
            ("auth_headers_extended", "api_key_headers"),
            None,
        ):
            assert (
                tors.scrub_log_text(text, rules)
                == "Authorization: CustomScheme ***"
            )
            assert _span_intervals(text, rules) == [(28, 46)], rules
        for rules in (
            (
                "auth_headers",
                "auth_headers_strict",
                "cookie_headers",
                "api_key_headers",
                "oauth_tokens",
            ),
            tuple(tors.LOG_RULES_ALL),
        ):
            assert tors.scrub_log_text(text, rules) == "Authorization: ***"
            assert _span_intervals(text, rules) == [(15, 46)], rules

    @given(text=_nested_scheme_credential_texts())
    @settings(max_examples=200, deadline=None)
    def test_nested_scheme_credentials_mask_and_stay_a_fixed_point(
        self, text: str
    ) -> None:
        rules = list(tors.LOG_RULES_ALL)
        got = tors.scrub_log_text(text, rules)
        assert _NESTED_SCHEME_MARKER not in got, (
            f"text={_preview_text(text)!r} got={_preview_text(got)!r}"
        )
        assert tors.scrub_log_text(got, rules) == got, (
            f"text={_preview_text(text)!r} got={_preview_text(got)!r}"
        )

    def test_unknown_scheme_quoted_frame_shapes_mask_planted_canary(self) -> None:
        canary_shapes = [
            '"Authorization": ""Authorization": "BearerBearer "Authorization": "SECRETALPHA123"',
            '"Authorization": ""Authorization": "CustomScheme "Authorization": "SECRETALPHA123"',
        ]
        for text in canary_shapes:
            for rules in (
                ["auth_headers"],
                ["auth_headers", "bare_bearer"],
                None,
                ["auth_headers_strict"],
                tuple(tors.LOG_RULES_ALL),
            ):
                got = tors.scrub_log_text(text, rules)
                assert "SECRETALPHA123" not in got, (rules, text, got)
                assert "***" in got, (rules, text, got)
                assert tors.scrub_log_text(got, rules) == got, (rules, text, got)
            assert tors.scrub_log_text(text, ["auth_headers_extended"]) == text
        escaped = r'\"Authorization\": \"CustomScheme "SECRETALPHA123"\"'
        for rules in (
            ["auth_headers"],
            ["auth_headers", "bare_bearer"],
            ["auth_headers_extended"],
            None,
        ):
            got = tors.scrub_log_text(escaped, rules)
            assert "SECRETALPHA123" not in got, (rules, got)
            assert "***" in got, (rules, got)
            assert got == r'\"Authorization\": \"CustomScheme ***', (rules, got)
            assert tors.scrub_log_text(got, rules) == got, (rules, got)
        for rules in (["auth_headers_strict"], tuple(tors.LOG_RULES_ALL)):
            got = tors.scrub_log_text(escaped, rules)
            assert "SECRETALPHA123" not in got, (rules, got)
            assert got == r'\"Authorization\": \"***', (rules, got)
            assert tors.scrub_log_text(got, rules) == got, (rules, got)
        empty_quoted = [
            (
                '"Authorization": ""Authorization": "BearerBearer "',
                '"Authorization": ***"',
            ),
            (
                '"Authorization": ""Authorization": "CustomScheme "',
                '"Authorization": ***"',
            ),
        ]
        for text, expected in empty_quoted:
            for rules in (
                ["auth_headers"],
                ["auth_headers", "bare_bearer"],
                None,
            ):
                got = tors.scrub_log_text(text, rules)
                assert got == expected, (rules, text, got)
                assert tors.scrub_log_text(got, rules) == got, (rules, text, got)
        false_positive = '"Authorization": "BearerBearer "Authorization": "'
        for rules in (["auth_headers", "bare_bearer"], None):
            assert tors.scrub_log_text(false_positive, rules) == false_positive
        changed_control = 'Authorization: ""Authorization": "CustomScheme tok123"'
        for rules in (
            ["auth_headers"],
            ["auth_headers", "bare_bearer"],
            None,
        ):
            got = tors.scrub_log_text(changed_control, rules)
            assert "tok123" not in got, (rules, got)
            assert "***" in got, (rules, got)
            assert tors.scrub_log_text(got, rules) == got, (rules, got)
        assert (
            tors.scrub_log_text(changed_control, ["auth_headers"])
            == 'Authorization: ""Authorization": "CustomScheme ***"'
        )
        span_pin = r'\"Authorization\": \"CustomScheme "secret"\"'
        for rules in (
            None,
            ("auth_headers",),
            ("auth_headers_extended",),
            ("auth_headers", "auth_headers_extended"),
        ):
            assert _span_intervals(span_pin, rules) == [(34, 44)], rules
        for rules in (("auth_headers_strict",), tuple(tors.LOG_RULES_ALL)):
            assert _span_intervals(span_pin, rules) == [(21, 44)], rules

    def test_header_left_boundaries_and_lane_ownership_stay_pinned(self) -> None:
        my_auth = "myauthorization: CustomScheme token=secret"
        assert tors.scrub_log_text(my_auth, ["auth_headers"]) == my_auth
        assert _span_intervals(my_auth, ("auth_headers",)) == []
        x_auth = "X-Authorization: SSWS tok123"
        assert tors.scrub_log_text(x_auth, ["auth_headers_extended"]) == x_auth
        assert _span_intervals(x_auth, ("auth_headers_extended",)) == []
        assert (
            tors.scrub_log_text(x_auth, tuple(tors.LOG_RULES_ALL))
            == "X-Authorization: SSWS ***"
        )
        status_tail = "Authorization: CustomScheme token=secret status=200"
        assert (
            tors.scrub_log_text(status_tail, tuple(tors.LOG_RULES_ALL))
            == "Authorization: *** status=200"
        )
        assert _span_intervals(status_tail, tuple(tors.LOG_RULES_ALL)) == [(15, 40)]
        assert "secret" not in tors.scrub_log_text(
            status_tail, tuple(tors.LOG_RULES_ALL)
        )

    def test_redacted_legacy_anchor_shapes_stay_fixed(self) -> None:
        cases = [
            (
                "Authorization: Bearer Authorization=***",
                "Authorization: Bearer Authorization=***",
            ),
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
                assert tors.scrub_log_text(got, rules) == got, (text, rules)
        assert _span_intervals(
            "Authorization=Basic dXNlcjpwYXNz,Authorization=***",
            ("auth_headers",),
        ) == [(20, 32)]

    @pytest.mark.parametrize(
        "suffix", ["\u034f", "\u2800"], ids=["default-ignorable", "blank-filler"]
    )
    def test_renderless_glued_suffix_keeps_literal_output(self, suffix: str) -> None:
        text = f'Authorization: "abc"{suffix}'
        rules = ["auth_headers_strict"]
        expected = f'Authorization: "***"{suffix}'

        assert tors.scrub_log_text(text, rules) == expected
        assert tors.scrub_log_text(expected, rules) == expected

    def test_strict_auth_array_preserved_marker_stays_span_free(self) -> None:
        text = '{"authorization": ["***"]}'
        redactor = one_round_redactor("auth_headers_strict")
        assert redactor.scrub(text) == text
        assert redactor.find_spans(text) == []
        assert tors.scrub_log_text(text, ["auth_headers_strict"]) == text

        marked = '{"authorization": ["Bearer SECRETALPHA"]}'
        masked = '{"authorization": ["Bearer ***"]}'
        assert tors.scrub_log_text(marked, ["auth_headers_strict"]) == masked
        assert redactor.scrub(marked) == masked
        assert redactor.find_spans(marked)
        assert "SECRETALPHA" not in masked
        assert tors.scrub_log_text(masked, ["auth_headers_strict"]) == masked


class TestSecretTokenLogRule:
    def test_digit_led_slack_final_section_masks_under_secret_tokens(self) -> None:
        # The final alnum class consumes digits too: a digit run not followed
        # by a dash rewinds into that final run rather than refusing the token.
        text = "xoxb-1-23"
        assert tors.scrub_log_text(text, ["secret_tokens"]) == "***"
        assert tors.scrub_log_text("***", ["secret_tokens"]) == "***"


# --- scheme-collapsed correlation-tail literal policy ---------------------------------

_SCHEME_CORRELATION_RULE_SETS = (
    ("legacy", ("auth_headers",)),
    ("extended", ("auth_headers_extended",)),
    ("strict", ("auth_headers_strict",)),
    ("all", tuple(tors.LOG_RULES_ALL)),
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
    ("all", tuple(tors.LOG_RULES_ALL)),
):
    for _tail in _SCHEME_CORRELATION_UNCHANGED_TAILS:
        _text = f"Authorization: {_SCHEME_CORRELATION_TOKEN}{_tail}"
        _SCHEME_CORRELATION_EXPLICIT_CASES.append(
            (
                f"{_rules_name}-clean-{len(_SCHEME_CORRELATION_EXPLICIT_CASES)}",
                _text,
                _rules,
                _text,
            )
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
def test_scheme_collapsed_correlation_tails_keep_published_tail_policy(
    text: str, rules: tuple[str, ...], expected: str
) -> None:
    out = tors.scrub_log_text(text, rules)

    assert out == expected, (text, rules)
    assert tors.scrub_log_text(out, rules) == out, (text, rules, out)


def test_scheme_collapsed_correlation_literal_pins() -> None:
    cases = (
        (
            ("auth_headers",),
            "Authorization: Basic~0123456789ab status=401",
            "Authorization: ***",
        ),
        (
            ("auth_headers",),
            '{"msg": "failed Authorization: Bearer~0123456789ab\\trejected", "ok": 1}',
            '{"msg": "failed Authorization: ***", "ok": 1}',
        ),
        (
            ("auth_headers",),
            "Authorization: github~0123456789ab Bearer secret_token_123456",
            "Authorization: github~0123456789ab Bearer ***",
        ),
        (
            ("auth_headers_extended",),
            "Authorization: Basic~0123456789ab status=401",
            "Authorization: ***",
        ),
        (
            ("auth_headers_extended",),
            "Authorization: github~0123456789ab Bearer secret_token_123456",
            "Authorization: github~0123456789ab Bearer ***",
        ),
        (
            ("auth_headers_strict",),
            "Authorization: github~0123456789ab Bearer secret_token_123456",
            "Authorization: github~0123456789ab ***",
        ),
        (
            tuple(tors.LOG_RULES_ALL),
            "Authorization: github~0123456789ab Bearer secret_token_123456",
            "Authorization: github~0123456789ab ***",
        ),
    )
    for rules, text, expected in cases:
        assert tors.scrub_log_text(text, rules) == expected, (text, rules)

    guarded = "Authorization: Bearer~2cfeea2142b1 Bearer secret_token_123456"
    assert _span_intervals(guarded, ("auth_headers_strict",)) == [(35, 61)]


# --- active-owner anchor handoff structured property space ---------------------------

_ANCHOR_API_KEY_NAMES = API_KEY_HEADER_NAMES
_ANCHOR_OAUTH_NAMES = OAUTH_KEY_NAMES
_ANCHOR_AUTH_NAMES = AUTH_HEADER_NAMES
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
    tails = tuple(
        tail for tail in _ANCHOR_TAILS if not (avoid_amp_tail and tail == "&next=1")
    )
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
        if len(rules) == 1:
            assert_one_round_stable(text, rules[0], expected=got)
        else:
            assert_fixed_point(text, rules, expected=got)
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
            assert tors.scrub_log_text(want, rules) == want


# --- punctuation-led bracket grammar structured matrix -------------------------------

_BRACKET_PREFIXES = (
    "(",
    "[",
    "[(a), (",
    "[(Authorization: Bearer secret), (",
    "[tag] ",
    'err="[" ',
    r'{"msg": "err=\"[" ',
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


def _assert_compiled_bracket_lane(rule: str, text: str, got: str) -> None:
    redactor = one_round_redactor(rule)
    assert redactor.scrub(text) == got
    assert redactor.scrub(got) == got
    assert_span_splice(text, redactor)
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
    got = assert_one_round_stable(text, rule)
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
        assert len(_BRACKET_PREFIXES) == 11
        assert len(_BRACKET_ROLES) == 5
        assert len(_BRACKET_SEAMS) == 2
        assert len(_BRACKET_AMP_COUNTS) == 4
        assert len(_BRACKET_EMPTY_QUOTES) == 5
        assert len(_BRACKET_WRAPPERS) == 5
        assert executed == 11_000

    def test_clean_bracket_prefixes_survive(self) -> None:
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
            (
                "[tag] Proxy-Authorization: ] mac=SECRETMARK42",
                "[tag] Proxy-Authorization: ***",
            ),
            (
                "[tag] Authorization: Bearer , SECRETMARK42",
                "[tag] Authorization: Bearer ***",
            ),
        )
        for text, expected in cases:
            got = tors.scrub_log_text(text, ["auth_headers_strict"])
            assert got == expected, (text, got)
            assert tors.scrub_log_text(got, ["auth_headers_strict"]) == got, text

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
                            label = (
                                f"role={role_name} closer={closer!r} "
                                f"quote={empty_quote!r} wrapper={wrapper} "
                                f"prefix={prefix!r}"
                            )
                            got = assert_one_round_stable(text, rule)
                            assert _BRACKET_MARKER not in got, (
                                label,
                                text,
                                got,
                                one_round_redactor(rule).find_spans(text),
                            )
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
            got = assert_one_round_stable(text, "auth_headers_strict")
            assert _BRACKET_MARKER not in got, (text, got)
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
                got = assert_one_round_stable(text, "auth_headers_strict")
                label = (payload, wrapper)
                assert _BRACKET_MARKER not in got, (label, text, got)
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


def _serializer_random_texts(
    seed: int = 1907, count: int = 96
) -> list[tuple[str, str, str]]:
    rng = random.Random(seed)
    alphabet = _SERIALIZER_PUNCTUATION + ("a", "b", "x", "1")
    cases: list[tuple[str, str, str]] = []
    for _ in range(count):
        family_name, lane, build = _SERIALIZER_FAMILIES[
            rng.randrange(len(_SERIALIZER_FAMILIES))
        ]
        body = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 7)))
        run = rng.randrange(0, 19)
        inner = "raw-secret" + body + "\\" * run
        tail = "".join(
            rng.choice(_SERIALIZER_PUNCTUATION) for _ in range(rng.randrange(0, 3))
        )
        shape = _SERIALIZER_SHAPES[rng.randrange(len(_SERIALIZER_SHAPES))]
        cases.append(
            (family_name, lane, _serialize_container(build(inner, tail), shape))
        )
    return cases


class TestSerializerWrappedContainers:
    def test_structured_serializer_sweep_keeps_frames_and_siblings(self) -> None:
        executed = 0
        for _family_name, lane, text in _serializer_structured_texts():
            got = tors.scrub_log_text(text, tors.LOG_RULES_ALL)
            assert "raw-secret" not in got, (
                f"lane={lane} text={_preview_text(text)!r} got={_preview_text(got)!r}"
            )
            assert tors.scrub_log_text(got, tors.LOG_RULES_ALL) == got
            _assert_serializer_sibling(
                got, _shape_of(text), require_mask="raw-secret" in text
            )
            assert_one_round_stable(text, lane)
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
        got = tors.scrub_log_text(text, tors.LOG_RULES_ALL)
        assert "raw-secret" not in got
        assert tors.scrub_log_text(got, tors.LOG_RULES_ALL) == got
        parsed = json.loads(ast.literal_eval(got)["payload"])
        assert parsed["next"] == "safe"
        assert parsed["hdr"] == "Authorization: ***"

    def test_seeded_random_serializer_sweep_is_stable_and_sibling_preserving(
        self,
    ) -> None:
        for _, lane, text in _serializer_random_texts():
            got = tors.scrub_log_text(text, tors.LOG_RULES_ALL)
            assert "raw-secret" not in got, (
                f"lane={lane} text={_preview_text(text)!r} got={_preview_text(got)!r}"
            )
            assert tors.scrub_log_text(got, tors.LOG_RULES_ALL) == got
            _assert_serializer_sibling(got, _shape_of(text))
            assert_one_round_stable(text, lane)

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
        inner=st.text(alphabet="ab\\\"',=:&;|{}[]()<>/ ", max_size=6),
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
        got = tors.scrub_log_text(text, tors.LOG_RULES_ALL)
        assert "raw-secret" not in got, (
            f"family={family_name} shape={shape} text={_preview_text(text)!r} "
            f"got={_preview_text(got)!r}"
        )
        assert tors.scrub_log_text(got, tors.LOG_RULES_ALL) == got
        _assert_serializer_sibling(got, shape)
        assert_one_round_stable(text, lane)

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
    def test_plain_wrapped_and_repr_escaped_cookie_values_mask_whole(
        self, text: str, expected: str
    ) -> None:
        got = tors.scrub_log_text(text, ["cookie_headers"])
        assert got == expected
        assert "secret123" not in got
        assert "extra=leak" not in got
        assert tors.scrub_log_text(got, ["cookie_headers"]) == got

    def test_api_key_header_masks_enclosing_json_closer_in_one_round(self) -> None:
        text = '{"hdr": "x-api-key: \\"raw-secret\\"><\\")", "next": "safe"}'
        expected = '{"hdr": "x-api-key: ***", "next": "safe"}'
        assert one_round_redactor("api_key_headers").scrub(text) == expected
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
    def test_comma_joined_quoted_cookie_values_mask_whole(
        self, text: str, expected: str
    ) -> None:
        got = tors.scrub_log_text(text, ["cookie_headers"])

        assert got == expected
        assert "SECRET" not in got
        assert "opaque_cookie_val" not in got
        assert tors.scrub_log_text(got, ["cookie_headers"]) == got
        assert_one_round_stable(text, "cookie_headers", expected=got)

    @pytest.mark.parametrize("shape", ["raw", "repr", "repr_solo", "raw_array"])
    def test_comma_joined_quoted_cookie_values_preserve_serializer_siblings(
        self, shape: str
    ) -> None:
        text = _serialize_container(
            'hdr Cookie: theme="dark", session=SECRETVALUE', shape
        )

        got = tors.scrub_log_text(text, ["cookie_headers"])

        assert "SECRETVALUE" not in got
        _assert_serializer_sibling(got, shape)
        assert_one_round_stable(text, "cookie_headers", expected=got)

    @pytest.mark.parametrize(
        ("text", "rules", "expected", "secret"),
        [
            (
                r'[{"hdr": "access_token=\"ZK9SECRET\""}, 3]',
                tors.LOG_RULES_ALL,
                r'[{"hdr": "access_token=\"***\""}, 3]',
                "ZK9SECRET",
            ),
            (
                r'["access_token=\"ZK9SECRET\"", "safe"]',
                tors.LOG_RULES_ALL,
                r'["access_token=\"***\"", "safe"]',
                "ZK9SECRET",
            ),
            (
                r'["access_token=\"ZK9SECRET\"", {"next": "safe"}]',
                tors.LOG_RULES_ALL,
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
        self,
        text: str,
        rules: list[str] | tuple[str, ...],
        expected: str,
        secret: str,
    ) -> None:
        got = tors.scrub_log_text(text, rules)
        assert got == expected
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
    "api_key": API_KEY_HEADER_NAMES,
    "auth_strict": AUTH_HEADER_NAMES,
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
    "api_key_headers": API_KEY_HEADER_NAMES,
    "auth_headers": AUTH_HEADER_NAMES,
    "auth_headers_extended": AUTH_HEADER_NAMES,
    "auth_headers_strict": AUTH_HEADER_NAMES,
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
    return f'"\U0001f600", "{marker}"'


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
    return one_round_redactor(builtin)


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
    assert_span_splice(text, redactor)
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
        assert _STRUCTURED_MARKER not in got, (label, got)
        assert tors.scrub_log_text(got, rules) == got, label
        if wrapper != "plain":
            _assert_serializer_sibling(got, _STRUCTURED_WRAPPER_SHAPES[wrapper])
        _assert_structured_compiled(_structured_lane(builtin), text, got, label=label)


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
        assert _STRUCTURED_MARKER not in got, (label, got)
        assert tors.scrub_log_text(got, rules) == got, label
        if wrapper != "plain":
            _assert_serializer_sibling(got, _STRUCTURED_WRAPPER_SHAPES[wrapper])
        _assert_structured_compiled(_structured_lane(builtin), text, got, label=label)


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


_SERIALIZED_ARRAY_PARITY_HEADERS = (
    ("cookie_headers", ("set-cookie", "cookie"), "session={secret}; Path=/", "***"),
    (
        "api_key_headers",
        API_KEY_HEADER_NAMES,
        "{secret}",
        "***",
    ),
    (
        "auth_headers",
        AUTH_HEADER_NAMES,
        "Bearer {secret}",
        "Bearer ***",
    ),
    (
        "auth_headers_extended",
        AUTH_HEADER_NAMES,
        "Bearer {secret}",
        "Bearer ***",
    ),
    (
        "auth_headers_strict",
        AUTH_HEADER_NAMES,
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


def test_serialized_header_array_lanes_mask_every_rendition() -> None:
    for lane, headers, template, masked in _SERIALIZED_ARRAY_PARITY_HEADERS:
        redactor = one_round_redactor(lane)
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
                assert redactor.scrub(text) == expected, (lane, header, text)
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
        assert tors.scrub_log_text(out, [lane]) == out, (lane, depth)
        parsed: object = json.loads(out)
        for _ in range(depth):
            assert isinstance(parsed, str)
            parsed = json.loads(parsed)
        assert isinstance(parsed, dict)
        assert parsed["user"] == "ada", (lane, depth)
        assert parsed[header] == list(masked_elements), (lane, depth)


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
    redactor = one_round_redactor("uri_query_creds_extended")

    out = tors.scrub_log_text(text, rules)

    assert out == expected
    assert redactor.scrub(text) == expected
    assert "SECRETMARK42" not in out
    assert tors.scrub_log_text(out, rules) == out
    assert redactor.scrub(out) == out
    for _ in range(depth + 1):
        out_obj = json.loads(out)
        expected_obj = json.loads(expected)
        assert out_obj == expected_obj
        out, expected = out_obj, expected_obj
        if not isinstance(out, str):
            assert out["request"]["method"] == method
            assert out["status"] == 200


@pytest.mark.parametrize(
    ("text", "rules", "expected"),
    [
        (
            '{"url": "https://x?password=secret", "token": "SECRETMARK42"}',
            tors.LOG_RULES_ALL,
            '{"url": "https://x?password=***"}',
        ),
        (
            '{"url":"https://x?password=secret", "next":"SECRETMARK42',
            tors.LOG_RULES_ALL,
            '{"url":"https://x?password=***',
        ),
        (
            '{"request":{"url":"https://x?password=secret","method":"POST"},"status":200}',
            tors.LOG_RULES_ALL,
            '{"request":{"url":"https://x?password=***","method":"POST"},"status":200}',
        ),
        (
            r'GET https://x?api_key=\tSECRETMARK42',
            tors.LOG_RULES_ALL,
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
            tors.LOG_RULES_ALL,
            '{\n  "msg": "password=***",\n  "user": "ada"\n}',
        ),
        (
            '{\n  "msg": "password=SECRETMARK42", "user": "ada"\n}',
            tors.LOG_RULES_ALL,
            '{\n  "msg": "password=***", "user": "ada"\n}',
        ),
        (
            '{\n  "items": [\n    "safe", "password=SECRETMARK42", "safe2"\n  ]\n}',
            tors.LOG_RULES_ALL,
            '{\n  "items": [\n    "safe", "password=***", "safe2"\n  ]\n}',
        ),
        (
            '{\n  "outer": {\n    "msg": "password=SECRETMARK42"}, "user": "ada"\n}',
            tors.LOG_RULES_ALL,
            '{\n  "outer": {\n    "msg": "password=***"}, "user": "ada"\n}',
        ),
        (
            '{\n  "items": [\n    "password=SECRETMARK42"], "user": "ada"\n}',
            tors.LOG_RULES_ALL,
            '{\n  "items": [\n    "password=***"], "user": "ada"\n}',
        ),
        (
            '{\n  "msg": "password=SECRETMARK42"} tail',
            tors.LOG_RULES_ALL,
            '{\n  "msg": "password=***"} tail',
        ),
        (
            '{\n  "msg": "password=SECRETMARK42"} " extra"',
            tors.LOG_RULES_ALL,
            '{\n  "msg": "password=***"} " extra"',
        ),
        (
            '{\n  "outer": {\n    "msg": "password=SECRETMARK42"} "token": "SECRETMARK42"\n}',
            tors.LOG_RULES_ALL,
            '{\n  "outer": {\n    "msg": "password=***\n}',
        ),
        (
            '{\n  "msg": "password=SECRETMARK42", "token": "SECRETMARK42"\n}',
            tors.LOG_RULES_ALL,
            '{\n  "msg": "password=***\n}',
        ),
        (
            '{"outer":{"msg":"password=SECRETMARK41"},"token":"SECRETMARK42"}',
            tors.LOG_RULES_ALL,
            '{"outer":{"msg":"password=***',
        ),
        (
            '{"msg":"password=SECRETMARK41" "password":"SECRETMARK42"}',
            tors.LOG_RULES_ALL,
            '{"msg":"password=***"}',
        ),
        (
            '{"msg":"password=SECRETMARK41"\t"password":"SECRETMARK42"}',
            tors.LOG_RULES_ALL,
            '{"msg":"password=***"}',
        ),
        (
            repr(json.dumps({"msg": "password=SECRETMARK42", "user": "ada"})),
            tors.LOG_RULES_ALL,
            repr(json.dumps({"msg": "password=***", "user": "ada"})),
        ),
        (
            '"password="password=S',
            tors.LOG_RULES_ALL,
            '"password="password=***',
        ),
        (
            r'\"password="foo\"bar"',
            tors.LOG_RULES_ALL,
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
def test_conninfo_and_tail_hardening_literals(
    text: str, rules: collections.abc.Sequence[str], expected: str
) -> None:
    out = tors.scrub_log_text(text, rules)

    assert out == expected
    assert "SECRETMARK42" not in out
    assert tors.scrub_log_text(out, rules) == out


def test_mixed_delimiter_glued_headers_mask_whole() -> None:
    text = "authorization: a key=bauthorization=a key=b" * 4
    rules = ("auth_headers_strict",)

    out = tors.scrub_log_text(text, rules)

    assert out == "authorization: ***"
    assert "key=b" not in out
    assert "authorization=a" not in out
    assert tors.scrub_log_text(out, rules) == out


# --- URI query header boundary literals and property ----------------------------------

_URI_QUERY_HEADER_NAMES = API_KEY_HEADER_NAMES + AUTH_HEADER_NAMES
_URI_QUERY_RULE_SETS = (
    ("api_key_headers",),
    ("auth_headers_strict",),
    ("api_key_headers", "uri_query_creds_extended"),
    ("auth_headers_strict", "api_key_headers"),
    tuple(tors.LOG_RULES_ALL),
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
def test_uri_query_header_boundaries_pin_mask_and_frame(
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
    assert tors.scrub_log_text(out, rules) == out

    if "authorization" in name:
        known = f"GET https://x/v1{prefix}{name}=Bearer tok123 rejected"
        known_expected = f"GET https://x/v1{prefix}{name}=Bearer *** rejected"
        known_out = tors.scrub_log_text(known, rules)
        assert known_out == known_expected, (known, rules)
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
            tuple(tors.LOG_RULES_ALL),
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
            tuple(tors.LOG_RULES_ALL),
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
def test_uri_query_nested_amp_sibling_boundaries_pin_mask_and_frame(
    text: str, rules: collections.abc.Sequence[str], expected: str
) -> None:
    out = tors.scrub_log_text(text, rules)

    assert out == expected, (text, rules)
    assert tors.scrub_log_text(out, rules) == out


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
def test_uri_query_blank_quote_resume_pins_literal(
    text: str, expected: str
) -> None:
    rules = ("auth_headers_strict",)

    out = tors.scrub_log_text(text, rules)

    assert out == expected
    assert "SECRETVALUE" not in out
    assert "SECRET2" not in out
    assert tors.scrub_log_text(out, rules) == out


@pytest.mark.parametrize("quote", ['""', '" "'], ids=["empty", "whitespace"])
def test_uri_query_blank_quote_preserves_glued_companion_anchor(quote: str) -> None:
    text = f"?authorization=Bearer SECRETVALUE{quote}x-api-key:SECRET2"
    expected = "?authorization=Bearer ***x-api-key:***"

    out = tors.scrub_log_text(text, tuple(tors.LOG_RULES_ALL))

    assert out == expected
    assert "SECRETVALUE" not in out
    assert "SECRET2" not in out
    assert tors.scrub_log_text(out, tuple(tors.LOG_RULES_ALL)) == out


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
def test_uri_query_header_boundary_property_and_fixed_point(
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

    assert tors.scrub_log_text(out, rules) == out, (text, rules, out)


# --- the exhaustive sweep: the param-rule alphabet ------------------------------------
#
# Every string up to length 6 over [? & p w d = @] that contains a delimiter
# and a `p`: 67,200 cells. Claiming cells match the three documented default
# rules active on that alphabet: `[?&]pwd=<non-empty>` via `uri_query_creds`,
# `[?&]pw=<non-empty>` via `uri_query_creds_extended`, and word-bounded bare
# `pwd=<non-empty>` via `libpq_conninfo_creds`. Every other cell is identity.
_SWEEP_ALPHABET = ["?", "&", "p", "w", "d", "=", "@"]
_SWEEP_MAXLEN = 6
_SWEEP_TEXT_COUNT = 67_200
_SWEEP_CLAIMING_COUNT = 212
_SWEEP_PATTERN = re.compile(
    r"(?P<query>[?&])(?:pwd|pw)=(?P<query_value>[^&]+)"
    r"|(?<![A-Za-z0-9_])pwd=(?P<bare_value>[^&]+)"
)


def _sweep_texts() -> list[str]:
    texts: list[str] = []
    for length in range(1, _SWEEP_MAXLEN + 1):
        for tup in itertools.product(_SWEEP_ALPHABET, repeat=length):
            s = "".join(tup)
            if ("?" in s or "&" in s) and "p" in s:
                texts.append(s)
    return texts


def _predicted_param_sweep_output(text: str) -> tuple[str, bool]:
    parts: list[str] = []
    last = 0
    claimed = False
    for match in _SWEEP_PATTERN.finditer(text):
        value = match.group("query_value") or match.group("bare_value")
        key_end = match.end() - len(value)
        parts.append(text[last:key_end])
        parts.append("***")
        last = match.end()
        claimed = True
    parts.append(text[last:])
    return "".join(parts), claimed


def _assert_param_sweep_cell(text: str, got: str) -> None:
    expected, claimed = _predicted_param_sweep_output(text)
    assert got == expected, (text, expected, got)
    if claimed:
        assert "***" in got, text
    else:
        assert got == text, text
    assert tors.scrub_log_text(got) == got, text


@pytest.mark.sweep
class TestExhaustiveSweep:
    def test_param_alphabet_claim_predicate(self) -> None:
        texts = _sweep_texts()
        executed = 0
        claiming = 0
        for text in texts:
            got = tors.scrub_log_text(text)
            _, claimed = _predicted_param_sweep_output(text)
            _assert_param_sweep_cell(text, got)
            if got != text:
                assert claimed, text
                claiming += 1
            executed += 1
        assert executed == _SWEEP_TEXT_COUNT, (
            f"expected {_SWEEP_TEXT_COUNT} sweep vectors, executed {executed}"
        )
        assert claiming == _SWEEP_CLAIMING_COUNT, (
            f"expected {_SWEEP_CLAIMING_COUNT} claiming cells, found {claiming}"
        )
        assert claiming > 0


# The conninfo value grammar's quoted legs reproduce a regex's
# greedy-with-backtracking parse by hand (the doubled quote is the grammar's
# choice point). These cells plant a canary in every anchored `password=`
# value body across quote runs, escapes, and the unquoted fallback.
_QUOTE_SWEEP_TEXT_COUNT = 635
_QUOTE_SWEEP_CLAIMING_COUNT = 635
_QUOTE_SWEEP_CANARY = "Zq9QuotedCanary42"


def _expected_quoted_value_output(
    anchor: str, prefix: str, body: str, suffix: str
) -> str:
    if body == "a b":
        closes_frame = (prefix == "'" and suffix in ("'", "''")) or (
            prefix == '"' and suffix == '"'
        )
        tail = "" if closes_frame else f" b{suffix}"
    else:
        tail = suffix if suffix in ("&x=1", " x") else ""
    return f"{anchor}password=***{tail}"


def _quote_sweep_cells() -> list[tuple[str, str]]:
    """Built lazily: the per-PR lanes never execute this sweep, so paying for
    the list at import time is pure cost on every non-sweep run. Each cell
    carries its independent expected literal output derived from the fields."""
    cells: list[tuple[str, str]] = [
        (
            f"{anchor}password={open_run}{_QUOTE_SWEEP_CANARY}{close_run}",
            f"{anchor}password=***",
        )
        for anchor in ("", "?", "host=db ")
        for open_run in ("'" * n for n in range(0, 5))
        for close_run in ("'" * n for n in range(0, 5))
    ]
    for anchor in ("", "?"):
        for prefix in ("'", '"', "''", "\\'", '\\"'):
            for body in ("a", "a'b", 'a"b', "a\\'b", "a b", "a\\", "a'", 'a"'):
                for suffix in ("'", '"', "''", "\\'", "", "&x=1", " x"):
                    planted = body.replace("a", _QUOTE_SWEEP_CANARY, 1)
                    text = f"{anchor}password={prefix}{planted}{suffix}"
                    cells.append(
                        (
                            text,
                            _expected_quoted_value_output(anchor, prefix, body, suffix),
                        )
                    )
    return cells


def _assert_quoted_sweep_cell(text: str, expected: str, got: str) -> None:
    assert _QUOTE_SWEEP_CANARY in text, text
    assert got == expected, (text, expected, got)
    assert _QUOTE_SWEEP_CANARY not in got, (text, got)
    assert "password=" in got, (text, got)
    assert "***" in got, (text, got)
    assert tors.scrub_log_text(got) == got, (text, got)


@pytest.mark.sweep
class TestQuotedValueSweep:
    def test_quoted_value_canary_predicate(self) -> None:
        cells = _quote_sweep_cells()
        executed = 0
        claiming = 0
        for text, expected in cells:
            got = tors.scrub_log_text(text)
            _assert_quoted_sweep_cell(text, expected, got)
            if expected != text:
                claiming += 1
            executed += 1
        assert executed == _QUOTE_SWEEP_TEXT_COUNT, (
            f"expected {_QUOTE_SWEEP_TEXT_COUNT} sweep vectors, executed {executed}"
        )
        assert claiming == _QUOTE_SWEEP_CLAIMING_COUNT, (
            f"expected {_QUOTE_SWEEP_CLAIMING_COUNT} claiming cells, found {claiming}"
        )
        assert claiming > 0


# The OAuth value class selects its value class from the opening frame. Every
# string up to length 4 over this alphabet, in each of the four framings, pins
# that choice: a planted leading canary, structural closers, quote escapes,
# backslash runs, and the `&` boundary. Empty values are identity controls.
_OAUTH_ESCAPE_ALPHABET = ["\\", '"', "'", "x", "&", "u", "0", "}", "]"]
_OAUTH_ESCAPE_FRAMINGS = (
    ("access_token={}&x=1", "unquoted", None, True),
    ('"access_token": "{}", "expires_in": 3600', "quoted", '"', False),
    ("'client_secret': '{}', 'scope': 'read'", "quoted", "'", False),
    ('\\"client_assertion\\": \\"{}\\"', "escaped", '"', False),
)
_OAUTH_ESCAPE_SWEEP_TEXT_COUNT = 29_524
_OAUTH_ESCAPE_SWEEP_CLAIMING_COUNT = 29_520
_OAUTH_ESCAPE_SWEEP_EMPTY_COUNT = 4
_OAUTH_ESCAPE_CANARY = "Zq9OauthCanary42"


# Independent expected-output predictor for the OAuth value grammar. It models
# the documented frame and escape rules over the cell fields and never calls
# the scanner, so every sweep cell pins the full literal mask and preserved
# closer, suffix, and sibling bytes.
def _oauth_sweep_skip_hspace(text: str, start: int) -> int:
    while start < len(text) and text[start] in " \t":
        start += 1
    return start


def _oauth_sweep_value_byte(char: str) -> bool:
    return char not in " \t\r\n\v\f,;'\"\\&"


def _oauth_sweep_non_anchor_logfmt(text: str, start: int) -> bool:
    if start >= len(text) or not (text[start].isalpha() or text[start] == "_"):
        return False
    end = start
    while end < len(text) and (text[end].isalnum() or text[end] in "_-"):
        end += 1
    return (
        end + 1 < len(text)
        and text[end] == "="
        and not text[end + 1].isspace()
    )


def _oauth_sweep_json_sibling(text: str, start: int) -> bool:
    if start >= len(text) or text[start] not in "\"'":
        return False
    quote = text[start]
    cursor = start + 1
    while cursor < len(text):
        if text[cursor] == "\\":
            cursor += 2
            continue
        if text[cursor] == quote:
            break
        cursor += 1
    if cursor >= len(text):
        return False
    cursor = _oauth_sweep_skip_hspace(text, cursor + 1)
    if cursor >= len(text) or text[cursor] != ":":
        return False
    cursor = _oauth_sweep_skip_hspace(text, cursor + 1)
    if cursor >= len(text):
        return False
    if text[cursor] in "\"'":
        quote = text[cursor]
        cursor += 1
        while cursor < len(text):
            if text[cursor] == "\\":
                cursor += 2
                continue
            if text[cursor] == quote:
                return True
            cursor += 1
        return False
    value_start = cursor
    while cursor < len(text) and text[cursor] not in " \t\r\n,}])":
        cursor += 1
    return cursor > value_start


def _oauth_sweep_classify_even(
    text: str, quote_pos: int, quote: str, query_field: bool
) -> str:
    after = quote_pos + 1
    if after >= len(text):
        return "close"
    char = text[after]
    if char in "\r\n":
        return "close"
    if char == ",":
        nxt = _oauth_sweep_skip_hspace(text, after + 1)
        if _oauth_sweep_json_sibling(text, nxt):
            return "close"
        if (
            nxt >= len(text)
            or text[nxt] in "\r\n"
            or _oauth_sweep_non_anchor_logfmt(text, nxt)
        ):
            return "defer"
        return "content"
    if char in "}])":
        cursor = after
        while cursor < len(text) and text[cursor] in "}])":
            cursor += 1
        nxt = _oauth_sweep_skip_hspace(text, cursor)
        if nxt >= len(text) or text[nxt] in "\r\n":
            return "close"
        other_quote = "'" if quote == '"' else '"'
        if text[nxt] == other_quote and (
            nxt + 1 >= len(text) or text[nxt + 1] in "\r\n}]) ,\t"
        ):
            return "close"
        if _oauth_sweep_non_anchor_logfmt(text, nxt):
            return "defer"
        return "content"
    if char in ">;":
        nxt = _oauth_sweep_skip_hspace(text, after + 1)
        if (
            nxt >= len(text)
            or text[nxt] in "\r\n"
            or _oauth_sweep_non_anchor_logfmt(text, nxt)
        ):
            return "defer"
        return "content"
    if char == "&":
        if (
            query_field
            or after + 1 >= len(text)
            or text[after + 1] in "\r\n"
            or _oauth_sweep_non_anchor_logfmt(text, after + 1)
        ):
            return "defer"
        return "content"
    if char in " \t":
        nxt = _oauth_sweep_skip_hspace(text, after)
        if (
            nxt >= len(text)
            or text[nxt] in "\r\n"
            or _oauth_sweep_non_anchor_logfmt(text, nxt)
        ):
            return "defer"
        return "content"
    return "content"


def _oauth_sweep_scan_unquoted(text: str) -> int:
    limit = len(text)
    end = 0
    deferred: int | None = None
    while end < limit:
        char = text[end]
        if char in "\r\n":
            break
        if char == "\\":
            run_start = end
            while end < limit and text[end] == "\\":
                end += 1
            slashes = end - run_start
            if end >= limit:
                end = limit - 1 if slashes % 2 == 1 else limit
                break
            next_char = text[end]
            if next_char in "\"'":
                if slashes % 2 == 1:
                    end -= 1
                    break
                decision = _oauth_sweep_classify_even(text, end, next_char, True)
                if decision == "close":
                    deferred = None
                    break
                if decision == "defer":
                    quote_pos = end
                    end += 1
                    if next_char in text[end:]:
                        deferred = end
                        break
                    deferred = quote_pos
                    continue
                end += 1
                continue
            if slashes % 2 == 1:
                if text[end] in "\r\n":
                    end -= 1
                    break
                end += 1
            continue
        if char == "&":
            break
        if not _oauth_sweep_value_byte(char):
            break
        end += 1
    return deferred if deferred is not None else end


def _oauth_sweep_scan_quoted(text: str, quote: str, query_field: bool) -> int:
    limit = len(text)
    end = 0
    deferred: int | None = None
    escaped_content = False
    while end < limit:
        char = text[end]
        if char in "\r\n":
            break
        if char == "\\":
            run_start = end
            while end < limit and text[end] == "\\":
                end += 1
            slashes = end - run_start
            if end >= limit:
                end = limit - 1 if slashes % 2 == 1 else limit
                break
            next_char = text[end]
            if next_char == quote:
                if slashes % 2 == 1:
                    escaped_content = True
                    end += 1
                    continue
                if (
                    end + 1 < limit
                    and text[end + 1] == quote
                    and (end + 2 >= limit or text[end + 2] in "\r\n")
                ):
                    deferred = None
                    break
                decision = _oauth_sweep_classify_even(text, end, quote, query_field)
                if decision == "close":
                    deferred = None
                    break
                if decision == "defer":
                    deferred = end
                    escaped_content = False
                    end += 1
                    continue
                escaped_content = True
                end += 1
                continue
            if slashes % 2 == 1:
                if text[end] in "\r\n":
                    end += 1
                    continue
                end += 1
            continue
        if char == quote:
            deferred = None
            break
        if not escaped_content and not _oauth_sweep_value_byte(char):
            break
        end += 1
    return deferred if deferred is not None else end


def _oauth_sweep_scan_escaped(text: str, quote: str, query_field: bool) -> int:
    limit = len(text)
    end = 0
    structural_close: int | None = None
    escaped_content = False
    fail_closed = False
    while end < limit:
        char = text[end]
        if char in "\r\n":
            break
        if fail_closed:
            if char == "\\":
                run_start = end
                while end < limit and text[end] == "\\":
                    end += 1
                if (
                    end < limit
                    and text[end] == quote
                    and (end - run_start) % 4 == 1
                    and end + 1 < limit
                    and text[end + 1] == quote
                    and (end + 2 >= limit or text[end + 2] in "\r\n")
                ):
                    end -= 1
                    break
                continue
            if char == quote and (end + 1 >= limit or text[end + 1] in "\r\n"):
                break
            end += 1
            continue
        if structural_close is not None and char in " \t,;&":
            nxt = (
                _oauth_sweep_skip_hspace(text, end)
                if char in " \t"
                else _oauth_sweep_skip_hspace(text, end + 1)
            )
            if nxt >= limit or text[nxt] in "\r\n":
                return structural_close
            if _oauth_sweep_non_anchor_logfmt(text, nxt):
                end = nxt
                continue
            structural_close = None
            fail_closed = True
            continue
        if structural_close is not None and char in "}])":
            quote_pos = structural_close + 1
            if end > quote_pos + 1:
                nxt = end
                while nxt < limit and text[nxt] in "}])":
                    nxt += 1
                nxt = _oauth_sweep_skip_hspace(text, nxt)
                if nxt >= limit or text[nxt] in "\r\n":
                    clean = True
                elif text[nxt] == quote:
                    clean = (
                        _oauth_sweep_classify_even(text, nxt, quote, query_field)
                        == "close"
                    )
                elif text[nxt] == ",":
                    following = _oauth_sweep_skip_hspace(text, nxt + 1)
                    clean = _oauth_sweep_non_anchor_logfmt(text, following)
                else:
                    clean = _oauth_sweep_non_anchor_logfmt(text, nxt)
                if clean:
                    return structural_close
                structural_close = None
                fail_closed = True
                continue
            nxt = quote_pos + 1
            while nxt < limit and text[nxt] in "}])":
                nxt += 1
            nxt = _oauth_sweep_skip_hspace(text, nxt)
            if nxt < limit and text[nxt] == quote:
                end = nxt
                continue
            decision = _oauth_sweep_classify_even(text, quote_pos, quote, query_field)
            if decision == "close":
                return structural_close
            if decision == "defer":
                end = nxt
                continue
            structural_close = None
            fail_closed = True
            continue
        if structural_close is not None and char in "\"'":
            decision = _oauth_sweep_classify_even(text, end, char, query_field)
            if decision == "close":
                return structural_close
            if decision == "content":
                structural_close = None
                fail_closed = True
            end += 1
            continue
        if structural_close is not None and char == "\\":
            structural_close = None
            fail_closed = True
            continue
        if char == "\\":
            run_start = end
            while end < limit and text[end] == "\\":
                end += 1
            slashes = end - run_start
            if end >= limit:
                end = limit - 1 if slashes % 2 == 1 else limit
                break
            next_char = text[end]
            if next_char == quote:
                remainder = slashes % 4
                if remainder == 1 and slashes == 1:
                    structural_close = None
                    if _escaped_quote_is_closing(text, end + 1):
                        if end - 1 <= 0:
                            return 0
                        decision = _oauth_sweep_classify_even(
                            text, end, quote, query_field
                        )
                        if end + 1 < limit and text[end + 1] in "\"'":
                            decision = _oauth_sweep_classify_even(
                                text, end + 1, text[end + 1], query_field
                            )
                            if decision == "content":
                                fail_closed = True
                                end += 1
                                continue
                        if decision == "close":
                            end -= 1
                            break
                        if decision == "defer":
                            structural_close = end - 1
                            escaped_content = False
                        else:
                            escaped_content = True
                        end += 1
                        continue
                    if end + 1 < limit and text[end + 1] in "}])":
                        structural_close = end - 1
                        escaped_content = False
                    else:
                        escaped_content = True
                    end += 1
                    continue
                if remainder == 1:
                    decision = _oauth_sweep_classify_even(
                        text, end, quote, query_field
                    )
                    if decision != "content":
                        structural_close = None
                        end -= 1
                        break
                    if end + 1 < limit and text[end + 1] in "}])":
                        structural_close = end - 1
                        escaped_content = False
                    else:
                        structural_close = None
                        escaped_content = True
                    end += 1
                    continue
                if remainder == 3:
                    decision = _oauth_sweep_classify_even(
                        text, end, quote, query_field
                    )
                    if decision == "close":
                        structural_close = None
                        end -= 1
                        break
                    structural_close = end - 1 if decision == "defer" else None
                    escaped_content = decision == "content"
                    end += 1
                    continue
                structural_close = None
                decision = _oauth_sweep_classify_even(text, end, quote, query_field)
                if decision == "close":
                    break
                escaped_content = decision == "content"
                end += 1
                continue
            if slashes % 2 == 1:
                end += 1
                continue
            continue
        if char == quote:
            if escaped_content and not (
                end + 1 >= limit or text[end + 1] in "\r\n"
            ):
                fail_closed = True
                end += 1
                continue
            break
        if not escaped_content and not _oauth_sweep_value_byte(char):
            break
        end += 1
    if fail_closed:
        return end
    return structural_close if structural_close is not None else end


def _escaped_quote_is_closing(text: str, after: int) -> bool:
    if after >= len(text):
        return True
    char = text[after]
    return char in " \t\r\n\v\f,;&\"'"


def _oauth_sweep_preserved_tail(
    text: str, mode: str, quote: str | None, query_field: bool
) -> str:
    if mode == "unquoted":
        end = _oauth_sweep_scan_unquoted(text)
    elif mode == "quoted":
        assert quote is not None
        end = _oauth_sweep_scan_quoted(text, quote, query_field)
    else:
        assert quote is not None
        end = _oauth_sweep_scan_escaped(text, quote, query_field)
    return text[end:]


def _oauth_escape_sweep_cells() -> list[tuple[str, str, bool]]:
    """Built lazily: 29,524 cells that only the sweep lane consumes. Each
    non-empty cell carries its independent expected literal output."""
    cells: list[tuple[str, str, bool]] = []
    for length in range(5):
        for tup in itertools.product(_OAUTH_ESCAPE_ALPHABET, repeat=length):
            suffix = "".join(tup)
            for template, mode, quote, query_field in _OAUTH_ESCAPE_FRAMINGS:
                head, tail = template.split("{}")
                if suffix == "":
                    text = template.format("")
                    cells.append((text, text, True))
                else:
                    value = _OAUTH_ESCAPE_CANARY + suffix
                    text = template.format(value)
                    expected = (
                        head
                        + "***"
                        + _oauth_sweep_preserved_tail(
                            value + tail, mode, quote, query_field
                        )
                    )
                    cells.append((text, expected, False))
    return cells


def _assert_oauth_escape_sweep_cell(
    text: str, expected: str, got: str, *, empty: bool
) -> None:
    if empty:
        assert _OAUTH_ESCAPE_CANARY not in text, text
        assert got == expected, (text, expected, got)
        assert got == text, (text, got)
        return
    assert _OAUTH_ESCAPE_CANARY in text, text
    assert got == expected, (text, expected, got)
    assert _OAUTH_ESCAPE_CANARY not in got, (text, got)
    assert "***" in got, (text, got)
    assert tors.scrub_log_text(got, ["oauth_tokens"]) == got, (text, got)


@pytest.mark.sweep
class TestOauthEscapeSweep:
    def test_oauth_escape_canary_predicate(self) -> None:
        cells = _oauth_escape_sweep_cells()
        executed = 0
        claiming = 0
        empty_controls = 0
        for text, expected, is_empty in cells:
            got = tors.scrub_log_text(text, ["oauth_tokens"])
            _assert_oauth_escape_sweep_cell(text, expected, got, empty=is_empty)
            if is_empty:
                empty_controls += 1
            elif expected != text:
                claiming += 1
            executed += 1
        assert executed == _OAUTH_ESCAPE_SWEEP_TEXT_COUNT, (
            f"expected {_OAUTH_ESCAPE_SWEEP_TEXT_COUNT} sweep vectors, "
            f"executed {executed}"
        )
        assert claiming == _OAUTH_ESCAPE_SWEEP_CLAIMING_COUNT, (
            f"expected {_OAUTH_ESCAPE_SWEEP_CLAIMING_COUNT} claiming cells, "
            f"found {claiming}"
        )
        assert empty_controls == _OAUTH_ESCAPE_SWEEP_EMPTY_COUNT
        assert claiming > 0


class TestSweepPredicatesRejectUnderRedaction:
    def test_exhaustive_sweep_predicate_rejects_under_redacted_value(self) -> None:
        text = "?pwd=@"
        expected, claimed = _predicted_param_sweep_output(text)
        assert claimed
        assert expected == "?pwd=***"
        with pytest.raises(AssertionError):
            _assert_param_sweep_cell(text, text)
        sibling_text = "?pwd=@&x=1"
        sibling_expected, sibling_claimed = _predicted_param_sweep_output(sibling_text)
        assert sibling_claimed
        assert sibling_expected == "?pwd=***&x=1"
        with pytest.raises(AssertionError):
            _assert_param_sweep_cell(sibling_text, "?pwd=***")

    def test_quoted_value_sweep_predicate_rejects_under_redacted_value(self) -> None:
        text = f"?password='{_QUOTE_SWEEP_CANARY}'"
        expected = _expected_quoted_value_output("?", "'", "a", "'")
        assert expected == "?password=***"
        assert tors.scrub_log_text(text) == expected
        with pytest.raises(AssertionError):
            _assert_quoted_sweep_cell(text, expected, text)
        sibling_text = f"?password='{_QUOTE_SWEEP_CANARY}&x=1"
        sibling_expected = _expected_quoted_value_output("?", "'", "a", "&x=1")
        assert sibling_expected == "?password=***&x=1"
        assert tors.scrub_log_text(sibling_text) == sibling_expected
        with pytest.raises(AssertionError):
            _assert_quoted_sweep_cell(sibling_text, sibling_expected, "?password=***")

    def test_oauth_escape_sweep_predicate_rejects_under_redacted_value(self) -> None:
        text = f"access_token={_OAUTH_ESCAPE_CANARY}&x=1"
        expected = "access_token=***&x=1"
        assert tors.scrub_log_text(text, ["oauth_tokens"]) == expected
        with pytest.raises(AssertionError):
            _assert_oauth_escape_sweep_cell(text, expected, text, empty=False)
        with pytest.raises(AssertionError):
            _assert_oauth_escape_sweep_cell(
                text, expected, "access_token=***", empty=False
            )
        empty_text = "access_token=&x=1"
        with pytest.raises(AssertionError):
            _assert_oauth_escape_sweep_cell(
                empty_text, empty_text, "access_token=***&x=1", empty=True
            )


# --- the timing-lane CPU cells: the needle-chain linearity contract ---------------------
#
# Linearity is measured in calling-thread CPU time, not wall: the scrubbed work
# is single-threaded CPU (``py.detach`` keeps it on the calling thread), so a
# saturated or oversubscribed runner stretches wall without changing the work.
# The absolute ceilings below judge the pass's own cost at ambient load; the
# paired auth-anchor cell additionally pins the growth ratio over a doubling via
# ``min_thread_cpu_pair_ms`` + ``first_clean_ratio``.
_NEEDLE_CHAIN_UNIT = "\\nDETAIL:'x"
_USERINFO_FAIL_UNIT = "a://u:"


def _userinfo_fail_chain(k: int, m: int) -> str:
    return _USERINFO_FAIL_UNIT * k + "p" * m


@pytest.mark.timing
def test_scrub_escaped_needle_chain_stays_linear_on_the_ws_run_shape() -> None:
    """The escaped pass's linearity contract as a calling-thread CPU ceiling:
    the 235KB worst shape of the needle-chain lane (3,200 ``\\nDETAIL:``
    needles sharing one line, then a 200k trailing-whitespace run) scrubs
    inside 60ms of thread CPU. Derivation: the memoized pass is linear and
    measures ~0.4ms on this box (min-of-7, release), so 60ms is a ~140x sanity
    margin that only a complexity regression can reach: without memoization,
    per-needle line-state recomputation was O(K*M) (~350ms on this exact
    input), so a return to the superlinear scan overshoots the ceiling ~6x
    while any linear implementation, even one two orders of magnitude slower
    per byte, stays under. Thread CPU ignores scheduler descheduling, so a
    loaded runner cannot stretch the linear pass past the ceiling; the debug
    (maturin-develop) build still runs an order of magnitude slower than
    release; run timing cells in release. A timing-lane cell: the timing
    lane's 3.12 leg runs it, per-PR matrix legs deselect it."""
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
    assert tors.scrub_log_text(text, rules) == text
    assert min_thread_cpu_ms(
        lambda: tors.scrub_log_text(text, rules), samples=7
    ) < 60.0
    key_run = "url=https://x:8080&" + "k" * 200_000 + "@example.test"
    expected = (
        "url=https://***@example.test"
        if rules == ["uri_userinfo_full"]
        else "url=https://x:***@example.test"
    )
    assert tors.scrub_log_text(key_run, rules) == expected
    assert "k" * 100 not in expected
    assert min_thread_cpu_ms(
        lambda: tors.scrub_log_text(key_run, rules), samples=7
    ) < 60.0


@pytest.mark.timing
def test_scrub_userinfo_escaped_detail_gutter_flood_stays_linear() -> None:
    """Linearity contract for the native Rust gutter scanner: a gutter flood
    with no ``DETAIL:`` terminator must complete in one linear pass inside the
    60ms calling-thread CPU ceiling for both escaped and real-newline shapes."""
    escaped_flood = "a://u:\\n" + "    +   | " * 4_000
    real_flood = "\n" + "    +   | " * 4_000
    assert tors.scrub_log_text(escaped_flood, ["uri_userinfo"]) == escaped_flood
    assert tors.scrub_log_text(escaped_flood) == escaped_flood
    assert tors.scrub_log_text(real_flood) == real_flood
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
    """The scanners' linearity contract as a calling-thread CPU ceiling:
    repeated near-miss heads that never complete (``Authorization`` with no
    colon, ``Bearer`` with no value, a bare ``eyJ`` run, a ``;sig=`` with an
    empty value, an ``xkey=v&`` flood whose longest-first name walk fails the
    ``[?&]`` anchor) must cost one pass, not a rescan per candidate, and the
    OAuth ``:``/``=`` head floods and unterminated PEM header flood that do
    claim and redact must also stay linear. Each lane scrubs 200KB and 400KB
    of the unit under its own rule inside 60ms of thread CPU. Measured min-of-7
    calling-thread CPU in this build is ~0.15-3.1ms at 200KB and ~0.3-6.1ms at
    400KB, a ~10-390x margin only a complexity regression can reach; a
    quadratic rescan-per-candidate pass on 200KB costs ~100-500ms on these
    repeated ``Authorization``, ``Bearer``, ``eyJ``, ``=``, ``:``, ``;`` and
    unterminated-PEM shapes. No RATIO is asserted: sub-millisecond samples sit
    on the frequency-ramp/cache cliff, where the linear baseline drifts past any
    fixed ratio band under scheduler load, while the thread-CPU ceiling is
    independent of ambient descheduling and still separates the two complexity
    classes with zero ratio noise. Timing-lane: the 3.12 leg runs it, per-PR
    legs deselect it."""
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
        (list(tors.LOG_RULES_ALL), "Authorization: Bearer ", "Authorization: Bearer ***"),
        (
            list(tors.LOG_RULES_DEFAULT),
            "Authorization: Bearer Cookie: sid=secret123\n",
            "Cookie: ***",
        ),
        (
            list(tors.LOG_RULES_ALL),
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
    rules: list[str], unit: str, expected_fragment: str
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
    assert expected_fragment in out
    assert "secret123" not in out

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
    JSON-embedded, quoted, and escaped-quoted streams. Each lane scrubs 200KB
    and 400KB inside 60ms of calling-thread CPU; measured min-of-7 on this
    build is ~0.35-0.9ms at 200KB and ~0.7-1.8ms at 400KB, so the linear
    doubling sits ~33-170x under the ceiling while a quadratic rescan per
    record would grow ~4x over that span and trip it."""
    text = unit * (200_000 // len(unit))
    large = text + text
    assert min_thread_cpu_ms(
        lambda: tors.scrub_log_text(text, ["cookie_headers"]), samples=7
    ) < 60.0, unit
    assert min_thread_cpu_ms(
        lambda: tors.scrub_log_text(large, ["cookie_headers"]), samples=7
    ) < 60.0, unit

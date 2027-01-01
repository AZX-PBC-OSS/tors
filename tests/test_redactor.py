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

import json
import re
import unicodedata
from collections.abc import Callable
from typing import Any

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

import tors
from redactor_support import (
    _FOLD_MODES,
    _REDACTOR_PARITY_CASE_KEYS,
    _REDACTOR_PARITY_FOLDED_DEPENDENT_KEYS,
    _REDACTOR_PARITY_REFUSAL_KEYS,
    _REDACTOR_PARITY_TOP_LEVEL_KEYS,
    DEFAULT_SALT,
    ESCAPED_JSON,
    REDACTOR_RULE_PARITY,
    WFA_KEYS,
    _redactor_parity_options,
    digest,
    warden_redactor,
)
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

# --- allowlists, kv key-matching options, and the parity matrix ------------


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

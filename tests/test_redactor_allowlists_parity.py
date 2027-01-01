"""The cross-surface parity matrix, allowlists, and kv key-matching options.

Pinned by observable output: strict schema validation of the parity matrix,
the TaskQ/Warden/Cennan/WFA matrix that the compiled rules must satisfy and
refuse, non-vacuous one-round parity coverage for every log lane and preset,
the published scrub-support vocabulary, allowlist options on every rule
builder, a builtin rule exempting its own matches, ASCII-case-only
allowlist folding, explicit-null refusals, kv key-matching options agreeing
with the key matcher, separator equivalence, fold-equivalent unicode
substring keys, the direct option-builder mapping, and allowlists charged
before deduplication.

Parity with the four consumer oracles this engine exists to replace (TaskQ,
Warden, Cennan, WFA) is transcribed from their Python ``re`` chains into
the engine's vocabulary with no ``re`` anywhere: each golden is the
consumer's own documented input/output shape. The fail-closed properties
get their own cells: an allowlisted or validator-rejected high-priority
candidate can never suppress a secret it overlaps, a partial overlap
merges into a union that leaves no fragment in clear, and a token
replacement digests the whole union.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

import tors
from redactor_support import (
    _FOLD_MODES,
    _REDACTOR_PARITY_CASE_KEYS,
    _REDACTOR_PARITY_FOLDED_DEPENDENT_KEYS,
    _REDACTOR_PARITY_REFUSAL_KEYS,
    _REDACTOR_PARITY_TOP_LEVEL_KEYS,
    REDACTOR_RULE_PARITY,
    _redactor_parity_options,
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



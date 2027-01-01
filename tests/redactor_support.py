"""Shared ``CompiledRedactor`` test builders and parity data.

Fixtures and helpers used by more than one redactor test module: the token
digest, the medical-record-number charset, the literal-rule builder, the
refusal assertions, the fold-mode table, the shared ``redactor_rule_parity.json``
matrix with its key sets, the preserved-prefix semicolon-led cases, the WFA
key list, and the Warden consumer redactor. This module is test
support only — never a production oracle.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from pathlib import Path

import pytest

import tors

DEFAULT_SALT = "tors/compiled_redactor/v1"
ESCAPED_JSON = json.dumps(json.dumps({"password": "secret"}))[1:-1]

# The medical-record-number value class: alnum plus the dash.
MRN_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-"


def digest(salt: str, matched: str) -> str:
    """The engine's token digest: 12 lowercase hex of sha256(salt + match)."""
    return hashlib.sha256((salt + matched).encode()).hexdigest()[:12]


def _rewrite(name: str, stage: int, source: str, replacement: str) -> dict[str, object]:
    """A literal rule at ``stage`` that rewrites ``source`` to ``replacement``."""
    return tors.Rule.literals(name, [source], stage=stage, replace=replacement)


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


def _redactor_parity_options(case: dict) -> dict:
    return {key: case[key] for key in _REDACTOR_PARITY_OPTIONS if key in case}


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

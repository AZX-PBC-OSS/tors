"""Runtime definitions for the typing aliases and TypedDicts declared in
``tors/__init__.pyi``.

Importing ``from tors import JSONValue, SecretRuleName, Span`` works at runtime
as well as during static type checking, without adding type-only symbols to
``tors.__all__``.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from typing import Any, Literal, Protocol, TypedDict


class _JSONMapping(Protocol):
    def __len__(self) -> int: ...
    def __iter__(self) -> Iterator[str | int | float | bool | None]: ...
    def items(self) -> Iterable[tuple[str | int | float | bool | None, JSONValue]]: ...


JSONValue = (
    str
    | int
    | float
    | bool
    | None
    | Sequence["JSONValue"]
    | _JSONMapping
)

_DecodedJSON = (
    str
    | int
    | float
    | bool
    | None
    | list["_DecodedJSON"]
    | dict[str, "_DecodedJSON"]
)


class Span(TypedDict):
    type: str
    start: int
    end: int


class ScrubPiiReport(TypedDict):
    text: str
    redacted: dict[str, int]
    skipped: dict[str, int]
    spans: list[Span]


class ScrubSecretsReport(TypedDict):
    text: str
    redacted: dict[str, int]
    spans: list[Span]


SecretRuleName = Literal[
    "aws_access_key",
    "slack_token",
    "stripe_key",
    "github_token",
    "pem_key",
    "github_pat",
    "github_legacy_token",
    "pem_key_truncated",
    "airtable_token",
    "sendgrid_key",
    "webhook_secret",
    "huggingface_token",
    "groq_key",
    "npm_token",
    "pypi_token",
    "openai_key",
    "anthropic_key",
    "google_api_key",
    "xai_key",
    "gcp_oauth_token",
    "azure_account_key",
    "gitlab_token",
    "modal_token",
    "fireworks_key",
    "minted_token",
    "jwt_token",
]
SecretRulePreset = Literal["default", "all"]

LogRuleName = Literal[
    "pg_detail_lines",
    "uri_userinfo",
    "auth_headers",
    "oauth_tokens",
    "jwt_tokens",
    "presigned_url_sigs",
    "uri_query_creds",
    "uri_query_creds_extended",
    "libpq_conninfo_creds",
    "secret_tokens",
    "pem_key_truncated",
]

PiiRuleName = Literal[
    "contact_email",
    "contact_phone",
    "api_keys",
    "iban",
    "credit_card",
    "us_ssn",
    "ipv4",
]


class GroundingSnippet(TypedDict):
    text: str
    start: int
    end: int
    score: float


class GroundingResult(TypedDict):
    snippets: list[GroundingSnippet]
    score: float


class SentenceGrounding(TypedDict):
    sentences: list[GroundingSnippet]
    score: float


class ChunkQuality(TypedDict):
    integrity: float
    cohesion: float


class GroundingReportSentence(TypedDict):
    text: str
    start: int
    end: int
    best_source: int | None
    score: float
    grounded: bool


class GroundingReportAggregate(TypedDict):
    grounded_ratio: float
    grounded: int
    sentences: int
    mean_score: float
    best_score: float
    coverage: float
    query_score: float


class GroundingReport(TypedDict):
    sentences: list[GroundingReportSentence]
    aggregate: GroundingReportAggregate


RepairAction = TypedDict(
    "RepairAction",
    {
        "action": str,
        "path": str,
        "detail": str,
        "from": _DecodedJSON | None,
        "to": _DecodedJSON | None,
        "suggestion": str | None,
    },
)

StemmerLanguage = Literal[
    "arabic",
    "danish",
    "dutch",
    "english",
    "finnish",
    "french",
    "german",
    "greek",
    "hungarian",
    "italian",
    "norwegian",
    "portuguese",
    "romanian",
    "russian",
    "spanish",
    "swedish",
    "tamil",
    "turkish",
]


class RedactorSpan(TypedDict):
    start: int
    end: int
    rule: str
    label: str


class RedactorReport(TypedDict):
    text: str
    counts: dict[str, int]
    spans: list[RedactorSpan]


RedactorRule = Mapping[str, Any]
RedactorMatchMode = Literal["exact", "segment", "substring"]


class DedupResult(TypedDict):
    kept: list[int]
    dropped: list[int]
    groups: list[list[int]]


class CandidatePairs(TypedDict):
    pairs: list[tuple[int, int]]

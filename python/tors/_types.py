"""Single source of truth for tors's public typing aliases and TypedDicts.

Re-exported by both ``tors/__init__.py`` (runtime) and ``tors/__init__.pyi``
(static type checking) so ``from tors import JSONValue, SecretRuleName, Span``
resolves to one definition without adding type-only symbols to
``tors.__all__``.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from typing import Any, Literal, Protocol, TypedDict


# Structural covariant JSON value alias used for input parameters such as
# `content_hash(obj)`.
#
# Container positions use structural `Sequence` and `_JSONMapping` so callers
# can pass typed containers like `dict[str, str]`, `dict[str | int, float]`,
# or `list[int]` under strict type checking without casts (invariant
# `list`/`dict` and key-invariant `Mapping` would reject them). Because those
# protocols are structural, static typing is intentionally wider than the
# runtime container check in `content_hash` — which accepts only `list`,
# `tuple`, and `dict` (and their subclasses) and raises `TypeError` for other
# sequences or mappings such as `bytes`, `bytearray`, `range`, `memoryview`,
# or `MappingProxyType`.
#
# Dict keys are restricted to `str | int | float | bool | None` (anything else
# is a `TypeError`). Under the default `content_hash(..., spec="python")`,
# non-str keys hash as their JSON spelling ("1", "1.0", "true", "null"), so
# dicts that compare equal under Python's key aliasing
# ({True: x} == {1: x} == {1.0: x}) hash differently; canonicalize numeric-key
# dicts before using that spec as a cache or dedup key. `spec="jcs"` and
# `canonical_json_jcs` require `str` keys instead. Recursive aliases use forward
# references on every level below the top.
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

# The `spec=` closed set of `content_hash`: which canonical form the digest
# covers. `"python"` (the default) is the stdlib expression
# `json.dumps(obj, sort_keys=True, separators=(",", ":"))` with default
# `ensure_ascii` and `allow_nan`, the form every earlier version hashed;
# `"jcs"` is RFC 8785 (JSON Canonicalization Scheme): raw UTF-8 strings,
# ECMA-262 number spellings, UTF-16 code-unit key order, and I-JSON safe
# integers only, for cross-language signatures and content addressing.
ContentHashSpec = Literal["python", "jcs"]

# Concrete decoded JSON output shape (used by `RepairAction["from"]` /
# `RepairAction["to"]`): strictly a subtype of covariant `JSONValue` so
# `content_hash(action["from"])` works directly, while preserving concrete
# `isinstance(v, dict)` narrowing without `Unknown`.
_DecodedJSON = (
    str
    | int
    | float
    | bool
    | None
    | list["_DecodedJSON"]
    | dict[str, "_DecodedJSON"]
)


# The scrub report's one redaction span, ordered by start, codepoint
# indices into the INPUT text.
class Span(TypedDict):
    type: str
    start: int
    end: int


# `scrub_pii_report`'s shape, all four keys present every time:
# `text` is the scrubbed output (== scrub_pii(...) byte-exact),
# `redacted` the per-rule + per-family counts (lowercase family names,
# absent types omitted), `skipped` the detected-but-preserved families
# (always {} when families=None), `spans` the redaction spans.
class ScrubPiiReport(TypedDict):
    text: str
    redacted: dict[str, int]
    skipped: dict[str, int]
    spans: list[Span]


# `scrub_secrets_report`'s shape, all three keys present every time:
# `text` is the scrubbed output (== scrub_secrets(...) byte-exact),
# `redacted` the per-kind counts (lowercase names, absent kinds omitted;
# the stripe rule reports stripe_live / stripe_test separately and the
# github lanes report github_token / github_pat / github_legacy_token),
# `spans` the redaction spans (one scan, input codepoint indices, no offset
# mapping).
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
]
LogRulePreset = Literal["default", "all"]

# The `scrub_pii` `rules=` closed set: the two contact rules, the keys rule,
# and the four opt-in structured rules.
PiiRuleName = Literal[
    "contact_email",
    "contact_phone",
    "api_keys",
    "iban",
    "credit_card",
    "us_ssn",
    "ipv4",
]


# One `highlight` snippet: CHARACTER offsets (`start`/`end`, Python
# codepoint indices) into the ORIGINAL text argument — `text[start:end]`
# is exactly `text`, and the span's ROUGE-W-shaped F1 against the query
# (`score`, in [0.0, 1.0]).
class GroundingSnippet(TypedDict):
    text: str
    start: int
    end: int
    score: float


# `highlight`'s shape, both keys present every time: `snippets` ordered by
# position, non-overlapping (empty when there is no overlap at all), and
# `score` the best snippet's score (0.0 when `snippets` is empty).
class GroundingResult(TypedDict):
    snippets: list[GroundingSnippet]
    score: float


# `ground_sentences`' shape: one GroundingSnippet-shaped entry per UAX #29
# sentence of the text, in position order, and `score` the best sentence's
# score (the MAX, not the mean; 0.0 when `sentences` is empty).
class SentenceGrounding(TypedDict):
    sentences: list[GroundingSnippet]
    score: float


# `chunk_quality`'s shape, both keys present every time, both in [0.0, 1.0]:
# `integrity` the fraction of the text's UAX #29 sentences no chunk boundary
# crosses (Block Integrity), `cohesion` the mean within-chunk
# sentence-to-chunk Dice similarity over width-3 word shingles (tors's
# dependency-free lexical proxy for the study's embedding-cosine ICC, not a
# drop-in for its numbers).
class ChunkQuality(TypedDict):
    integrity: float
    cohesion: float


# `chunk_markdown`'s shape, offset-only: `start` and `end` are Python str
# index (codepoint) offsets with `text[start:end]` the verbatim chunk, and
# `section_path` is the enclosing ATX heading titles outermost first (`()` for
# preamble content). There is no `text` key.
class MarkdownChunk(TypedDict):
    start: int
    end: int
    section_path: tuple[str, ...]


# One `grounding_report` sentence entry, all six keys present every time:
# the UAX #29 sentence's exact bounds (`text[start:end]` is `text`),
# `best_source` the index of the best-aligning source (`None` when there are
# no sources or no source shares a token), `score` that alignment's ROUGE-W
# F1 in [0.0, 1.0] (0.0 when `best_source` is None), and `grounded` the
# threshold verdict (`score >= threshold` and an alignment exists).
class GroundingReportSentence(TypedDict):
    text: str
    start: int
    end: int
    best_source: int | None
    score: float
    grounded: bool


# `grounding_report`'s aggregate, all seven keys present every time:
# `grounded_ratio` the grounded fraction of sentences (0.0 for no sentences),
# `grounded`/`sentences` the counts, `mean_score`/`best_score` the
# per-sentence score mean/max, `coverage` the text-level token utilization
# against the newline-joined sources (`grounding_coverage`'s recall reading,
# 0.0 with no sources), and `query_score` the optional query's
# `ground_sentences` aggregate (0.0 when no query was given).
class GroundingReportAggregate(TypedDict):
    grounded_ratio: float
    grounded: int
    sentences: int
    mean_score: float
    best_score: float
    coverage: float
    query_score: float


# `grounding_report`'s shape, both keys present every time.
class GroundingReport(TypedDict):
    sentences: list[GroundingReportSentence]
    aggregate: GroundingReportAggregate


# One `repair_json_diagnostics` entry, all six keys present every time
# (`from`/`to`/`suggestion` are None when the action did not move a value
# or offer a hint — a stable shape consumers can index blindly). The action
# vocabulary is documented as closed (coerce/.../unwrap_root_array), but the
# runtime spell stays plain `str`: a `Literal` would over-claim what Rust
# enforces. Functional spelling because `from` is a keyword.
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

# The Snowball languages tors exposes from `rust-stemmers` (18 of the crate's
# 38 algorithms): see tokenize_impl.rs's STEMMER_LANGUAGES (this is that same list,
# spelled as a type). Shared by tf_idf's, bm25_rank's, and apply_pipeline's
# stemmer= parameter.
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


# The `filter=` closed set of the word segmentation surface (`word_bounds`,
# `word_bounds_iter`, `word_count`, and the `tors.aio` twins of the list and
# count spellings): see segmentation_impl.rs's `WordFilter::NAMES`. `all`
# keeps every UAX #29 word segment (the contiguous partition that joins back
# to the input), `non_whitespace` drops the segments that are entirely
# whitespace (punctuation, emoji, and non-whitespace controls stay), and `alphanumeric` keeps
# only the segments carrying an `Alphabetic` or `Number` codepoint.
WordFilter = Literal["all", "non_whitespace", "alphanumeric"]


# One redaction span, in codepoint indices of the input text: the rule and
# label names that produced it, ordered by start.
class RedactorSpan(TypedDict):
    start: int
    end: int
    rule: str
    label: str


# `scrub_report`'s shape, all three keys present every time: `text` is the
# scrubbed output (identical to `scrub(text)`), `counts` the per-rule
# redacted counts (absent rules omitted), `spans` the redaction spans.
class RedactorReport(TypedDict):
    text: str
    counts: dict[str, int]
    spans: list[RedactorSpan]


RedactorRule = Mapping[str, Any]
# The closed set of key-matching modes `CompiledKeyMatcher` and `Rule.kv`
# accept.
RedactorMatchMode = Literal["exact", "segment", "substring"]

# The closed sets `Rule.*` and `Seg.*` spell their vocabulary with, one alias
# per Rust `NAMES` tuple: `Anchor::NAMES`, `QuoteMode::NAMES`,
# `Validator::NAMES`, `Boundary::NAMES`, and `Charset::NAMES`. Two of them
# accept a mapping instead of a name (`charset` takes `{"chars": ...}` and
# `boundary` takes `{"exclude": <charset>}`), which is why the builder
# annotations pair them with `dict[str, Any]`.
RedactorAnchor = Literal["query", "conninfo", "json", "header"]
RedactorQuoteMode = Literal[
    "single", "double", "json_escaped", "libpq_single", "unquoted"
]
RedactorValidator = Literal[
    "calendar_date",
    "geo_coordinates",
    "has_digit",
    "iban_mod97",
    "ipv4",
    "luhn",
    "us_aba_routing",
    "us_npi_luhn",
    "us_ssn",
]
RedactorBoundaryName = Literal["none", "word", "token"]
RedactorCharsetName = Literal[
    "alnum",
    "alpha",
    "digits",
    "hex",
    "upper_alnum",
    "token",
    "token_dot",
    "base64",
    "path_seg",
    "non_ws_delim",
]

# What a scan past a configured limit does: `"throw"` raises `ValueError`
# with the corresponding limit `.kind`, while `"redact"` answers fail-closed.
# For a standalone scrubber's input cap, that answer is `overflow_replacement`
# (default `"***"`), produced without reading the text. Shared by
# `CompiledRedactor` and the standalone scrubbers.
LimitExceededAction = Literal["throw", "redact"]

# `CompiledKeyMatcher`'s answer to a key past its `max_input_chars` cap, the
# mirror of `LimitExceededAction` for a matcher that answers with its own
# closed set: `"throw"` refuses with `.kind == "input_limit_exceeded"`, while
# `"match"` fails closed for `is_sensitive` (`True`, never a `False` nobody
# scanned for) and still refuses `matching_key`, because a matched key name
# cannot be fabricated from a text that was never examined.
KeyMatcherLimitExceededAction = Literal["throw", "match"]

# `CompiledKeyMatcher`'s case-fold alphabet. `"unicode"` folds every scalar
# by Unicode 17.0.0 simple case folding (`CaseFolding.txt` statuses `C` and
# `S`) plus the `U+0130`/`U+0131` to `i` tailoring CPython's `re.IGNORECASE`
# applies; full folding is excluded (`ß` does not match `ss`).
KeyCaseFold = Literal["ascii", "unicode"]

# The closed set of modes `CompiledRedactor.scrub_folded`,
# `CompiledRedactor.contains_folded`, `CompiledRedactor.find_spans_folded`, and
# `CompiledRedactor.matched_labels_folded` accept.
FoldMode = Literal[
    "nfkc_invisible",
    "nfkc_default_ignorable",
    "nfkc_renderless",
    "renderless",
    "default_ignorable",
    "minimal",
    "ascii_printable",
]

# The closed set of modes `fold_with_offsets` (and its `tors.aio` twin) accept:
# the redactor's `FoldMode` plus `"compact_alnum"`, which keeps only letters
# and decimal digits and therefore has no meaning for the redactor's folded
# lanes. `FoldMode` is a strict subset, so an annotation written against it
# still satisfies this one.
FoldWithOffsetsMode = Literal[
    "nfkc_invisible",
    "nfkc_default_ignorable",
    "nfkc_renderless",
    "renderless",
    "default_ignorable",
    "minimal",
    "ascii_printable",
    "compact_alnum",
]


# `dedup_near_dup`'s result, all three keys present every time, all indices
# into the INPUT order: `kept` the representatives (ascending; text i is
# kept iff no earlier kept text is within threshold of it, so input order is
# the tie-break), `dropped` the absorbed texts (ascending), `groups` a full
# partition of range(len(texts)) in representative order (each group is one
# kept representative followed by the texts it absorbed);
# `kept == [g[0] for g in groups]` and
# `sorted(kept + dropped) == list(range(len(texts)))` always hold.
class DedupResult(TypedDict):
    kept: list[int]
    dropped: list[int]
    groups: list[list[int]]


# `lsh_candidates`'s result: `pairs` is the deduplicated candidate pair list,
# each pair (i, j) with i < j, in ascending (i, j) order. An empty corpus
# (or one with no bucket-sharing signatures) yields `{"pairs": []}`.
class CandidatePairs(TypedDict):
    pairs: list[tuple[int, int]]


# The IR metrics' `duplicates=` closed set (`mrr`, `recall_at_k`,
# `precision_at_k`, `ndcg_at_k`): see rank_fusion_impl.rs's
# DUPLICATE_POLICY_NAMES.
DuplicatePolicy = Literal["deduplicate", "preserve_positions"]


# One operation of a `fuzzy_align_tokens` alignment, all four keys present
# every time: `kind` names the operation, `query_index`/`haystack_index` the
# positions it consumes (`None` on the side it does not consume, so a
# `delete` has no haystack index and an `insert` no query index), and `cost`
# the operation's cost in unit gaps (0.0 for a match, at most 1.0 for a
# substitution or a gap). The operations are ordered by position and their
# costs sum to the alignment's `cost`.
class TokenAlignmentOp(TypedDict):
    kind: Literal["match", "substitute", "delete", "insert"]
    query_index: int | None
    haystack_index: int | None
    cost: float


# `fuzzy_align_tokens`'s result, all five keys present every time:
# `haystack[start:end]` is the aligned span, `score` the normalized match
# quality in (0.0, 1.0] ((len(query) - cost) / len(query)), `cost` the total
# alignment cost in unit gaps (0.0 for an exact occurrence), and
# `operations` the ordered `TokenAlignmentOp` list when the caller asked for
# it, `None` otherwise.
class TokenAlignment(TypedDict):
    start: int
    end: int
    score: float
    cost: float
    operations: list[TokenAlignmentOp] | None

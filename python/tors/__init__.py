from __future__ import annotations

from types import ModuleType

from tors._tors import (
    AUTH_HEADER_SCHEMES,
    KEY_FAMILIES,
    LOG_RULES_ALL,
    LOG_RULES_DEFAULT,
    PII_RULES_ALL,
    PII_RULES_DEFAULT,
    PII_RULES_STRUCTURED,
    SECRET_RULES_ALL,
    SECRET_RULES_DEFAULT,
    CompiledKeyMatcher,
    CompiledLemmaDict,
    CompiledPatterns,
    CompiledRedactor,
    CompiledRegex,
    FoldedText,
    JsonRepairer,
    apply_pipeline,
    b64_decode,
    b64_encode_bytes,
    bm25_rank,
    canonical_json_jcs,
    chunk_by_lines,
    chunk_by_lines_iter,
    chunk_by_paragraphs,
    chunk_by_paragraphs_iter,
    chunk_by_sentences,
    chunk_by_sentences_iter,
    chunk_by_words,
    chunk_by_words_iter,
    chunk_cdc,
    chunk_hierarchical,
    chunk_markdown,
    chunk_overlap_cost,
    chunk_quality,
    chunk_text,
    chunk_text_iter,
    chunk_to_budget,
    chunk_to_offsets,
    contains_unescaped,
    content_hash,
    count_matches,
    daitch_mokotoff,
    decode_auto,
    decode_utf8,
    decode_utf16,
    dedent,
    dedup_near_dup,
    detect_encoding,
    diff_opcodes,
    diff_opcodes_lines,
    double_metaphone,
    extract_code_blocks,
    finalize,
    finalize_utf8,
    find_patterns,
    find_patterns_iter,
    find_unescaped,
    first_invalid_charset,
    first_invalid_offender,
    fold_with_offsets,
    fuzzy_align_tokens,
    get_close_matches,
    grapheme_bounds,
    grapheme_bounds_iter,
    grapheme_count,
    ground_sentences,
    grounding_coverage,
    grounding_report,
    has_visible_ink,
    highlight,
    hmac_sha256_digest,
    hmac_sha256_hex,
    html_unescape,
    is_grounded,
    jaro,
    jaro_winkler,
    json_is_valid,
    levenshtein,
    lsh_candidates,
    lsh_probability,
    lsh_threshold,
    md5_digest,
    md5_hex,
    merkle_diff,
    merkle_root,
    metaphone,
    minhash_jaccard,
    minhash_signature,
    minhash_weighted_jaccard,
    mrr,
    ndcg_at_k,
    nfc,
    nfd,
    nfkc,
    nfkd,
    normalize,
    nysiis,
    precision_at_k,
    quote,
    quote_plus,
    random_b62,
    random_b64url,
    random_hex,
    random_string,
    rank_fuse,
    recall_at_k,
    refined_soundex,
    repair_json,
    repair_json_diagnostics,
    repair_json_loads,
    replace_many,
    replace_many_masked,
    score_fuse,
    scrub_log_text,
    scrub_pii,
    scrub_pii_report,
    scrub_secrets,
    scrub_secrets_report,
    sentence_bounds,
    sentence_bounds_iter,
    sentence_count,
    sha1_digest,
    sha1_hex,
    sha256_digest,
    sha256_hex,
    sha512_digest,
    sha512_hex,
    shingle_dice,
    shingle_jaccard,
    simhash64,
    simhash128,
    simhash_distance,
    similarity_ratio,
    soundex,
    strip_accents,
    strip_code_fences,
    strip_controls,
    strip_html_tags,
    strip_invisible,
    strip_unstorable,
    tf_idf,
    truncate_ellipsis,
    truncate_suffix_to_bounds,
    truncate_to_bounds,
    truncate_to_bytes,
    unfold_spans,
    unquote,
    unquote_plus,
    utf8_byte_len,
    utf8_is_valid,
    utf16_byte_len,
    utf16_is_valid,
    uuid4,
    uuid4_bytes,
    uuid7,
    uuid7_bytes,
    uuid7_timestamp_ms,
    uuid_parse,
    uuid_version,
    weighted_minhash_signature,
    word_bounds,
    word_bounds_iter,
    word_count,
)
from tors._types import (
    CandidatePairs as CandidatePairs,
)
from tors._types import (
    ChunkQuality as ChunkQuality,
)
from tors._types import (
    ContentHashSpec as ContentHashSpec,
)
from tors._types import (
    DedupResult as DedupResult,
)
from tors._types import (
    DuplicatePolicy as DuplicatePolicy,
)
from tors._types import (
    FoldMode as FoldMode,
)
from tors._types import (
    FoldWithOffsetsMode as FoldWithOffsetsMode,
)
from tors._types import (
    GroundingReport as GroundingReport,
)
from tors._types import (
    GroundingReportAggregate as GroundingReportAggregate,
)
from tors._types import (
    GroundingReportSentence as GroundingReportSentence,
)
from tors._types import (
    GroundingResult as GroundingResult,
)
from tors._types import (
    GroundingSnippet as GroundingSnippet,
)
from tors._types import (
    JSONValue as JSONValue,
)
from tors._types import (
    KeyCaseFold as KeyCaseFold,
)
from tors._types import (
    KeyMatcherLimitExceededAction as KeyMatcherLimitExceededAction,
)
from tors._types import (
    LimitExceededAction as LimitExceededAction,
)
from tors._types import (
    LogRuleName as LogRuleName,
)
from tors._types import (
    LogRulePreset as LogRulePreset,
)
from tors._types import (
    MarkdownChunk as MarkdownChunk,
)
from tors._types import (
    PiiRuleName as PiiRuleName,
)
from tors._types import (
    RedactorAnchor as RedactorAnchor,
)
from tors._types import (
    RedactorBoundaryName as RedactorBoundaryName,
)
from tors._types import (
    RedactorCharsetName as RedactorCharsetName,
)
from tors._types import (
    RedactorMatchMode as RedactorMatchMode,
)
from tors._types import (
    RedactorQuoteMode as RedactorQuoteMode,
)
from tors._types import (
    RedactorReport as RedactorReport,
)
from tors._types import (
    RedactorRule as RedactorRule,
)
from tors._types import (
    RedactorSpan as RedactorSpan,
)
from tors._types import (
    RedactorValidator as RedactorValidator,
)
from tors._types import (
    RepairAction as RepairAction,
)
from tors._types import (
    ScrubPiiReport as ScrubPiiReport,
)
from tors._types import (
    ScrubSecretsReport as ScrubSecretsReport,
)
from tors._types import (
    SecretRuleName as SecretRuleName,
)
from tors._types import (
    SecretRulePreset as SecretRulePreset,
)
from tors._types import (
    SentenceGrounding as SentenceGrounding,
)
from tors._types import (
    Span as Span,
)
from tors._types import (
    StemmerLanguage as StemmerLanguage,
)
from tors._types import (
    TokenAlignment as TokenAlignment,
)
from tors._types import (
    TokenAlignmentOp as TokenAlignmentOp,
)
from tors._types import (
    WordFilter as WordFilter,
)
from tors.redactor import Replace, Rule, Seg

__all__ = [
    "AUTH_HEADER_SCHEMES",
    "CHARSET_B62",
    "CHARSET_B64URL",
    "CHARSET_HEX_LOWER",
    "CHARSET_HEX_MIXED",
    "CHARSET_HEX_UPPER",
    "KEY_FAMILIES",
    "LOG_RULES_ALL",
    "LOG_RULES_DEFAULT",
    "PII_RULES_ALL",
    "PII_RULES_DEFAULT",
    "PII_RULES_STRUCTURED",
    "SECRET_RULES_ALL",
    "SECRET_RULES_DEFAULT",
    "CompiledKeyMatcher",
    "CompiledLemmaDict",
    "CompiledPatterns",
    "CompiledRedactor",
    "CompiledRegex",
    "FoldedText",
    "JsonRepairer",
    "Replace",
    "Rule",
    "Seg",
    # The dunder sorts first by ASCII ('_' < 'a'..): the package version,
    # a published attribute (metadata-read, see its declaration below),
    # not an internal.
    "__version__",
    "apply_pipeline",
    "b64_decode",
    "b64_encode_bytes",
    "bm25_rank",
    "canonical_json_jcs",
    "chunk_by_lines",
    "chunk_by_lines_iter",
    "chunk_by_paragraphs",
    "chunk_by_paragraphs_iter",
    "chunk_by_sentences",
    "chunk_by_sentences_iter",
    "chunk_by_words",
    "chunk_by_words_iter",
    "chunk_cdc",
    "chunk_hierarchical",
    "chunk_markdown",
    "chunk_overlap_cost",
    "chunk_quality",
    "chunk_text",
    "chunk_text_iter",
    "chunk_to_budget",
    "chunk_to_offsets",
    "contains_unescaped",
    "content_hash",
    "count_matches",
    "daitch_mokotoff",
    "decode_auto",
    "decode_utf8",
    "decode_utf16",
    "dedent",
    "dedup_near_dup",
    "detect_encoding",
    "diff_opcodes",
    "diff_opcodes_lines",
    "double_metaphone",
    "extract_code_blocks",
    "finalize",
    "finalize_utf8",
    "find_patterns",
    "find_patterns_iter",
    "find_unescaped",
    "first_invalid_charset",
    "first_invalid_offender",
    "fold_with_offsets",
    "fuzzy_align_tokens",
    "get_close_matches",
    "grapheme_bounds",
    "grapheme_bounds_iter",
    "grapheme_count",
    "ground_sentences",
    "grounding_coverage",
    "grounding_report",
    "has_visible_ink",
    "highlight",
    "hmac_sha256_digest",
    "hmac_sha256_hex",
    "html_unescape",
    "is_grounded",
    "jaro",
    "jaro_winkler",
    "json_is_valid",
    "levenshtein",
    "lsh_candidates",
    "lsh_probability",
    "lsh_threshold",
    "md5_digest",
    "md5_hex",
    "merkle_diff",
    "merkle_root",
    "metaphone",
    "minhash_jaccard",
    "minhash_signature",
    "minhash_weighted_jaccard",
    "mrr",
    "ndcg_at_k",
    "nfc",
    "nfd",
    "nfkc",
    "nfkd",
    "normalize",
    "nysiis",
    "precision_at_k",
    "quote",
    "quote_plus",
    "random_b62",
    "random_b64url",
    "random_hex",
    "random_string",
    "rank_fuse",
    "recall_at_k",
    "refined_soundex",
    "repair_json",
    "repair_json_diagnostics",
    "repair_json_loads",
    "replace_many",
    "replace_many_masked",
    "score_fuse",
    "scrub_log_text",
    "scrub_pii",
    "scrub_pii_report",
    "scrub_secrets",
    "scrub_secrets_report",
    "sentence_bounds",
    "sentence_bounds_iter",
    "sentence_count",
    "sha1_digest",
    "sha1_hex",
    "sha256_digest",
    "sha256_hex",
    "sha512_digest",
    "sha512_hex",
    "shingle_dice",
    "shingle_jaccard",
    "simhash64",
    "simhash128",
    "simhash_distance",
    "similarity_ratio",
    "soundex",
    "strip_accents",
    "strip_code_fences",
    "strip_controls",
    "strip_html_tags",
    "strip_invisible",
    "strip_unstorable",
    "tf_idf",
    "truncate_ellipsis",
    "truncate_suffix_to_bounds",
    "truncate_to_bounds",
    "truncate_to_bytes",
    "unfold_spans",
    "unquote",
    "unquote_plus",
    "utf8_byte_len",
    "utf8_is_valid",
    "utf16_byte_len",
    "utf16_is_valid",
    "uuid4",
    "uuid4_bytes",
    "uuid7",
    "uuid7_bytes",
    "uuid7_timestamp_ms",
    "uuid_parse",
    "uuid_version",
    "weighted_minhash_signature",
    "word_bounds",
    "word_bounds_iter",
    "word_count",
]

# Pinned common alphabets for first_invalid_charset — published module data,
# not validator functions: the generic engine stays the single engine (named
# wrappers would delegate to the same core for zero performance gain, pure
# API surface), and the constants kill the real friction, spelling a
# 62-character alphabet correctly at every call site. See docs/api.md's
# "Common alphabets" for the scope decision these encode, including what is
# deliberately absent (padded base64, UUID, digits) and why.

# The base62 id alphabet: digits, then upper, then lower.
CHARSET_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
# The RFC 4648 §5 url-safe alphabet, unpadded: JWT segments, url-safe tokens.
CHARSET_B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
# Lowercase hex digests.
CHARSET_HEX_LOWER = "0123456789abcdef"
# Uppercase hex digests.
CHARSET_HEX_UPPER = "0123456789ABCDEF"
# The 22-char union of the two hex spellings: case-insensitive hex digests.
CHARSET_HEX_MIXED = "0123456789abcdefABCDEF"

__version__: str

try:
    # The installed distribution's version (the wheel's own metadata), not a
    # second literal to drift against it: importlib.metadata is the stdlib's
    # answer, and the fallback keeps `import tors` alive anywhere the
    # distribution metadata is absent (a source tree imported off-path), at
    # the cost of __version__ reporting the unknown rather than lying.
    from importlib.metadata import PackageNotFoundError
    from importlib.metadata import version as _metadata_version

    __version__ = _metadata_version("tors")
except PackageNotFoundError:  # pragma: no cover - metadata-off environments
    __version__ = "unknown"


def __getattr__(name: str) -> ModuleType:
    """The lazy ``documents`` door (PEP 562): ``tors.documents`` on an
    imported base package imports the shim (and through it the
    tors-documents payload wheel) on first touch, so a plain ``import
    tors`` still loads no engine (the split-wheel doctrine, pinned by the
    laziness gate). A missing payload wheel answers with the shim's own
    ImportError install hint; every other name is the standard module
    AttributeError."""
    if name == "documents":
        import tors.documents as documents

        return documents
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

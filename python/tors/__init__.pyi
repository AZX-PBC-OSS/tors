from collections.abc import Callable, Hashable, Iterable, Iterator, Mapping, Sequence
from typing import Any, Literal, NoReturn, Protocol, SupportsIndex, overload

# Public typing aliases and TypedDicts live once in `tors._types` and are
# re-exported explicitly here (PEP 484) and in `tors/__init__.py` (runtime).
from ._types import (
    CandidatePairs as CandidatePairs,
)
from ._types import (
    ChunkQuality as ChunkQuality,
)
from ._types import (
    ContentHashSpec as ContentHashSpec,
)
from ._types import (
    DedupResult as DedupResult,
)
from ._types import (
    DuplicatePolicy as DuplicatePolicy,
)
from ._types import (
    FoldMode as FoldMode,
)
from ._types import (
    FoldWithOffsetsMode as FoldWithOffsetsMode,
)
from ._types import (
    GroundingReport as GroundingReport,
)
from ._types import (
    GroundingReportAggregate as GroundingReportAggregate,
)
from ._types import (
    GroundingReportSentence as GroundingReportSentence,
)
from ._types import (
    GroundingResult as GroundingResult,
)
from ._types import (
    GroundingSnippet as GroundingSnippet,
)
from ._types import (
    JSONValue as JSONValue,
)
from ._types import (
    KeyCaseFold as KeyCaseFold,
)
from ._types import (
    KeyMatcherLimitExceededAction as KeyMatcherLimitExceededAction,
)
from ._types import (
    LimitExceededAction as LimitExceededAction,
)
from ._types import (
    LogRuleName as LogRuleName,
)
from ._types import (
    LogRulePreset as LogRulePreset,
)
from ._types import (
    MarkdownChunk as MarkdownChunk,
)
from ._types import (
    PiiRuleName as PiiRuleName,
)
from ._types import (
    RedactorAnchor as RedactorAnchor,
)
from ._types import (
    RedactorBoundaryName as RedactorBoundaryName,
)
from ._types import (
    RedactorCharsetName as RedactorCharsetName,
)
from ._types import (
    RedactorMatchMode as RedactorMatchMode,
)
from ._types import (
    RedactorQuoteMode as RedactorQuoteMode,
)
from ._types import (
    RedactorReport as RedactorReport,
)
from ._types import (
    RedactorRule as RedactorRule,
)
from ._types import (
    RedactorSpan as RedactorSpan,
)
from ._types import (
    RedactorValidator as RedactorValidator,
)
from ._types import (
    RepairAction as RepairAction,
)
from ._types import (
    ScrubPiiReport as ScrubPiiReport,
)
from ._types import (
    ScrubSecretsReport as ScrubSecretsReport,
)
from ._types import (
    SecretRuleName as SecretRuleName,
)
from ._types import (
    SecretRulePreset as SecretRulePreset,
)
from ._types import (
    SentenceGrounding as SentenceGrounding,
)
from ._types import (
    Span as Span,
)
from ._types import (
    StemmerLanguage as StemmerLanguage,
)
from ._types import (
    TokenAlignment as TokenAlignment,
)
from ._types import (
    TokenAlignmentOp as TokenAlignmentOp,
)
from ._types import (
    WordFilter as WordFilter,
)

# Structural protocol satisfied by any Pydantic v2 BaseModel subclass or
# instance (exposing ``model_json_schema() -> dict[str, Any]``) accepted by
# ``repair_json*``'s ``schema=`` parameter.
class JsonSchemaModel(Protocol):
    def model_json_schema(self) -> dict[str, Any]: ...

__version__: str
"""The installed distribution's version, read from its metadata
(``importlib.metadata.version("tors")``) at import; ``"unknown"`` where
the distribution metadata is absent (a source tree imported off-path) —
never a second literal to drift against the wheel."""

def normalize(text: str) -> str: ...
def finalize(text: str) -> tuple[str, str]: ...

# Replace every maximal run of scrubbed characters with a single ASCII
# space, or delete the run when replacement="", under the requested mode.
# mode="c0" (the default) scrubs C0 controls (U+0000-U+001F, tabs and
# newlines included) and DEL (U+007F): with the default replacement,
# byte-identical to re.compile(r"[\x00-\x1f\x7f]+").sub(" ", text). C1 controls
# (U+0080-U+009F) pass through untouched, deliberately (the adopted
# call-site regexes do not cover them either; covering them would silently
# change adopted behavior). mode="nonprintable" scrubs every non-printable
# scalar (str.isprintable() semantics: C0, DEL, C1, U+2028/U+2029,
# format/bidi controls, non-ASCII spaces, unassigned/private-use) the same
# way. strip_ansi=True first removes ANSI/VT500 escape sequences (CSI, OSC
# with BEL, ESC backslash, or 8-bit U+009C ST, DCS, SOS/PM/APC, two-byte
# escapes, and their 8-bit C1 forms), dropping an unterminated sequence at
# end of input, in the same pass. replacement is the closed policy for a
# scrubbed run: " " (the default) writes one space, "" deletes it; any other
# string is ValueError. No edge strip: a scrubbed run at either end becomes
# an edge space for the caller to strip.
# tors.strip_controls(s, **options) is s exactly when s is surrogate-free and
# survives every requested policy unchanged. A lone surrogate is neutralized
# to U+FFFD at the argument boundary: mode="nonprintable" collapses it with
# the surrounding non-printable run, mode="c0" keeps the replacement (not a
# C0 control).
#
# GIL note: detached_transform_surrogate_safe's shape, the same as
# normalize.
def strip_controls(
    text: str,
    *,
    mode: Literal["c0", "nonprintable"] = "c0",
    strip_ansi: bool = False,
    replacement: Literal[" ", ""] = " ",
) -> str: ...

# Delete every scalar a PostgreSQL text/varchar/jsonb string value cannot
# hold: U+0000 and every lone UTF-16 surrogate. Nothing else is touched:
# \n, \r, \t, the remaining C0 controls and DEL, C1 controls, a literal
# U+FFFD, and all ordinary Unicode including astral scalars survive
# verbatim. Reach for strip_controls when control runs must become spaces
# instead of being kept. This makes a value safe to store in a text column
# or a jsonb string value; it is not a JSON escaper (it never quotes,
# backslash-escapes, or validates JSON).
# tors.strip_unstorable(s) is s exactly when s holds no NUL and no lone
# surrogate; a surrogate-bearing argument never returns the original
# object, because its surrogates are deleted and the result is valid UTF-8.
#
# GIL note: detached_transform_surrogate_safe's shape, the same as
# strip_controls.
def strip_unstorable(text: str) -> str: ...

# The three `scrub_pii` rule presets, in their published order: the
# default `rules=None` selects (contacts, then keys), the opt-in
# structured set alone (canonical precedence order), and the full set in
# canonical PIPELINE order (api_keys -> contact_email -> the structured
# pass -> contact_phone). Passing a preset tuple back as `rules=` selects
# the same set; the ALL tuple is also the accepted set the unknown-name
# ValueError prints.
PII_RULES_DEFAULT: tuple[PiiRuleName, ...]
PII_RULES_STRUCTURED: tuple[PiiRuleName, ...]
PII_RULES_ALL: tuple[PiiRuleName, ...]

# Replace contact material (email addresses, phone numbers), credential
# material (the evidence-backed api-key families) and -- opt-in --
# checksum/structurally validated identifiers (payment cards, US SSNs,
# IBANs, IPv4 addresses) inside free text with correlation tokens:
# `@domain~<12 hex>` for an email,
# `prefix~<12 hex>` for a phone number: a `+`-led match keeps its
# dialling prefix, the first three code points ("+47" compact, "+1 "
# for the international spelling of a NANP number); a domestic match
# keeps the digest alone, no digits of the number (its head digits are
# the area code), and
# `<family prefix>~<12 hex>` for an API key (the prefix verbatim --
# sk-, sk-ant-, github_pat_, AIza, Bearer -- the non-secret half that
# tells the operator WHICH credential to rotate). The contact rules are
# a port of a private consumer's telemetry-safety module, pinned
# byte-identical to it at salt="" (tests/reference.py's quoted-pin
# oracle is the transcription); the api_keys rule is the credential
# extension past that contract (the JWT family is marker-scoped: a
# bare eyJ triple is never touched, the non-secret-cursor hazard).
#
# rules=None applies PII_RULES_DEFAULT -- the canonical order (the keys
# pass FIRST -- a key's tail can spell a domestic phone run and a whole
# key an email local part -- then email, then the STRUCTURED pass, then
# phone over its result); [] applies no rules (the original object for
# surrogate-free input); an unknown name is a ValueError naming the accepted
# set. The four structured rules are OPT-IN (PII_RULES_STRUCTURED, PII_RULES_ALL):
# each validates before it fires -- `credit_card` ISO/IEC 7812 Luhn over
# 13-19 digits with optional single space/hyphen separators,
# `us_ssn` the SSA assignment rules over `AAA-GG-SSSS`,
# `iban` ISO 13616 country length + MOD-97, `ipv4` four decimal octets
# 0-255 -- and each emits its own prefix (`cc~`, `ssn~`, `iban~`,
# `ipv4~`) so the operator can tell WHAT was redacted. The structured
# pass runs BEFORE the phone pass, so the domestic group re-cut cannot
# rewrite a digit window inside a spaced candidate (a spaced IBAN is one
# `iban~` token, not two phone tokens), and a structured token's digest
# tail is a phone breaker afterwards.
#
# salt=None resolves to ONE unified default tag, "tors/scrub_pii/v1",
# for EVERY rule -- contacts, keys and the structured rules share it (a
# fixed, non-secret, versioned domain-separation tag: a KNOWN salt still
# leaves candidate-list confirmation possible -- the tokens are
# redaction, not pseudonymization crypto; deployments that care pass
# their own salt, and a consumer migrating from an unsalted scrubber
# passes salt="" to keep its token values byte-identical for every
# rule). An explicit salt= overrides that default uniformly.
# The phone rule's digit class is Unicode Nd (every
# decimal digit script). Two grammars feed it: the `+`-led
# international one and the domestic NANP shapes (an un-plussed run of
# exactly ten digits, or eleven with an ASCII leading `1`, carrying a
# separator strictly between its first and last digit): the domestic
# match's token keeps no digits, the digest alone. Bare digit runs never
# match (the `+` anchoring is deliberate: order numbers and byte counts
# must survive), including a bare run behind a leading `-`, `.`, `(`, or
# `)` that the match span absorbs. A bounded canonical UUID
# (8-4-4-4-12 ASCII hex, either case) is opaque to the domestic grammar:
# its head digits never scrub and its tail never swallows the phone after
# it, while a number chained to one by `-`, `.`, `(`, or `)` stays unredacted
# (docs/api.md lists the full exclusion rules).
# families=None scrubs every key
# family this version knows
# (the set grows on new families -- callers needing stability list
# names explicitly); a list selects exactly those families (order
# irrelevant, duplicates deduped); unknown names and [] are
# ValueErrors; the selection is ignored when api_keys is not active.
# tors.scrub_pii(s, ...) is s exactly when s is surrogate-free and no active
# rule matches.
# A lone surrogate in text is neutralized 1:1 to U+FFFD at the argument
# boundary (a match AROUND it still scrubs; the output is valid UTF-8);
# a surrogate in salt=/rules=/families= is refused.
#
# max_input_chars caps the Unicode scalar values one call accepts (lone
# surrogates and astral scalars each count one), checked from the str's own
# length before the UTF-8 borrow and enforced even for rules=[];
# on_limit_exceeded picks the answer past it: "throw" (the default) raises
# ValueError with .kind == "input_limit_exceeded", while "redact" returns
# overflow_replacement (default "***") without reading the text at all.
# Normal matches here emit correlation tokens (PII tags and <head>~<digest>
# tokens rather than "***", which is scrub_log_text's mask), and callers can
# still set a distinct overflow_replacement if they want an explicit marker.
# An overflow_replacement configured under "throw", or longer than 64 KiB,
# is refused.
#
# GIL note: detached_transform_surrogate_safe's shape, the same as
# strip_controls -- every pass rides the same single detach.
def scrub_pii(
    text: str,
    rules: Sequence[PiiRuleName] | None = None,
    *,
    salt: str | None = None,
    families: Sequence[str] | None = None,
    max_input_chars: int | None = None,
    on_limit_exceeded: LimitExceededAction = "throw",
    overflow_replacement: str | None = None,
) -> str: ...

# The canonical key-family tuple, in the KeyFamily discriminant order: the
# base for "all but X" comprehensions
# (families=[f for f in tors.KEY_FAMILIES if f != "jwt"]) and the set
# the families= unknown-name error names. The set grows on new
# families (semver-visible); list names explicitly for stability.
KEY_FAMILIES: tuple[str, ...]

# The known HTTP authentication scheme table consulted by every auth-header
# lane for membership and prefix recognition, including default auth_headers
# ambiguity decisions, and used by auth_headers_extended and
# auth_headers_strict as the known-scheme set that selects their per-scheme
# value grammar, in canonical display casing and longest-first scanner order
# (which is the order this tuple publishes). Its nineteen entries are the
# fourteen IANA HTTP Authentication Schemes plus the non-IANA Token, ApiKey,
# NTLM, AWS4-HMAC-SHA256, and Hawk. A scheme in this table keeps its scheme
# prefix in every non-strict lane; an unknown scheme candidate outside this
# table that the opaque arm also claims fails closed across the whole value.
# It is the single source of the table every surface mirrors, so a caller can
# test known-scheme membership exactly the way the scanner does instead of
# re-spelling the list. The set grows on new schemes (semver-visible); compare
# ASCII case-insensitively, since that is how the scanner matches.
AUTH_HEADER_SCHEMES: tuple[str, ...]

# The report twin of scrub_pii: the same scrub for the same arguments
# (report["text"] == scrub_pii(...) byte-exact) plus the accounting --
# per-rule counts plus per-family counts (lowercase family names,
# absent types omitted) under "redacted" (the structured rules report
# under their own names: "iban", "credit_card", "us_ssn", "ipv4"),
# the detected-but-preserved
# families under "skipped" (the "preserved a JWT, log it separately"
# signal; always {} when families=None), and the redaction spans under
# "spans" (ordered by start, codepoint indices into the INPUT text,
# {"type": <rule> | "api_keys:<family>", "start": int, "end": int}).
# Empty input is the empty accounting. Same single-detach GIL model; the
# span dict list is built through the shared chunked marshalling (GIL-
# yielding every ~7ms on large reports), and Rust span names stay borrowed
# static strings with no per-span owned `String` allocation.
#
# max_input_chars caps the Unicode scalar values one call accepts. A report
# always refuses an oversized text with .kind == "input_limit_exceeded": an
# accounting assembled from a text no pass examined would describe redactions
# that never happened.
def scrub_pii_report(
    text: str,
    rules: Sequence[PiiRuleName] | None = None,
    *,
    salt: str | None = None,
    families: Sequence[str] | None = None,
    max_input_chars: int | None = None,
) -> ScrubPiiReport: ...


# Secret-token redaction grammars: the core vendor shapes (see
# src/secret_impl.rs for the pins and the per-grammar false-positive
# posture; prefix + length classes are intentionally recall-biased) plus
# the major-service grammars that share their canonical spelling with
# the keys rule (src/pii_impl.rs::KeyGrammar, the single source both
# scanners consume).
#
# Rules:
# aws_access_key (AKIA/ASIA + 16+ uppercase alphanumerics),
# slack_token (case-insensitive xox[abprso]- + digit sections + alnum
# tail), stripe_key (sk/rk/pk x live/test + 24+ alnum; the report says
# live vs test), github_token (ghp/gho/ghu/ghs/ghr_ + 36+ base62 -- the
# PREFIXED lane only), pem_key (the whole -----BEGIN/END PRIVATE KEY-----
# block span; RFC 7468 section 4's zero-word PKCS#8 label included),
# github_pat (github_pat_ + 22+), airtable_token (pat + 14 alnum + . +
# 64+ hex), sendgrid_key (SG.<22>.<43+>), webhook_secret (whsec_/whsk_ +
# 24+), huggingface_token (hf_ + 20+ alnum), groq_key (gsk_ + 20+
# alnum), npm_token (npm_ + 36+ alnum), pypi_token (pypi-AgE + 50+),
# openai_key (sk-/sk-proj-/sk-svcacct- + 20+), anthropic_key (sk-ant- +
# 20+), google_api_key (AIza + 35+), xai_key (xai- + 20+),
# gcp_oauth_token (ya29. + 20+), azure_account_key (AccountKey= + 40+),
# gitlab_token (glpat-/glagent-/... + 20+ and _gitlab_session= + 40+),
# modal_token (ak-/wk- + 20+), fireworks_key (fw-/fw_ + 20+),
# minted_token (azxdev_/wd-/w-/wa-/cn- vendor tokens: w- 32..=42 and
# wa- 32+ urlsafe-guarded, legacy w- 43+ unconditional), and jwt_token
# (marker-scoped Bearer + eyJ three-segment JWT). The two opt-in lanes:
# github_legacy_token (bare 40-hex only -- indistinguishable from a git
# SHA, so never in the default set) and pem_key_truncated (fused superset
# of pem_key: a complete block keeps its span, an unterminated BEGIN
# redacts through EOF).
#
# rules=None / "default" is the high-precision lane (every
# prefixed/marker grammar plus pem_key; NO bare 40-hex and NO truncated
# PEM); "all" adds github_legacy_token and pem_key_truncated. A
# sequence selects exactly its names; [] is the identity. Tokens are
# <head>~<12-hex digest> over sha256(salt + match); salt=None resolves to
# tors's "tors/scrub_secrets/v1" tag. Strictly idempotent: tokens are
# fixed points. tors.scrub_secrets(s, rules) is s exactly when s is
# surrogate-free and no grammar matched. A lone surrogate in text is
# neutralized 1:1 to U+FFFD (a match AROUND it still scrubs; the output is valid UTF-8);
# a surrogate in salt=/rules= is refused.
#
# GIL note: detached_transform_surrogate_safe's shape (the rules=/salt=
# validation under the GIL, the whole scan under one detach).
#
# max_input_chars caps the Unicode scalar values one call accepts;
# on_limit_exceeded picks the answer past it ("throw" raises ValueError with
# .kind == "input_limit_exceeded", "redact" returns overflow_replacement,
# default "***", without reading the text). The cap is checked from the str's
# own length before the UTF-8 borrow and enforced even for rules=[]. An
# overflow_replacement configured under "throw", or longer than 64 KiB, is
# refused.
def scrub_secrets(
    text: str,
    rules: SecretRulePreset | Sequence[SecretRuleName] | None = None,
    *,
    salt: str | None = None,
    max_input_chars: int | None = None,
    on_limit_exceeded: LimitExceededAction = "throw",
    overflow_replacement: str | None = None,
) -> str: ...

# The two `scrub_secrets` rule presets, in canonical rule order: the base
# for "default minus X" comprehensions and the exact membership
# `rules="default"`/`"all"` select. Passing a preset tuple back as
# `rules=` selects the same set.
SECRET_RULES_DEFAULT: tuple[SecretRuleName, ...]
SECRET_RULES_ALL: tuple[SecretRuleName, ...]

# The report twin of scrub_secrets: the same scrub for the same arguments
# (report["text"] == scrub_secrets(...) byte-exact) plus the accounting --
# per-kind counts (lowercase names, absent kinds omitted) under
# "redacted" and the redaction spans under "spans" (ordered by start,
# codepoint indices into the INPUT text, {"type": ..., "start": int,
# "end": int}). The scan is one pass, so the spans are input coordinates
# with no offset mapping. Empty input is the empty accounting. Same
# single-detach GIL model; the span dict list is built through the shared
# chunked marshalling (GIL-yielding every ~7ms on large reports), and Rust
# span names stay borrowed static strings with no per-span owned `String`
# allocation.
#
# max_input_chars caps the Unicode scalar values one call accepts, and a
# report always refuses an oversized text.
def scrub_secrets_report(
    text: str,
    rules: SecretRulePreset | Sequence[SecretRuleName] | None = None,
    *,
    salt: str | None = None,
    max_input_chars: int | None = None,
) -> ScrubSecretsReport: ...


# Named-rule log and exception-text scrubbing, byte-identical to the
# bounded fixed point of the grammar definition it ships with (the
# reference grammar lives in tests/reference.py and is differentially
# enforced by tests/test_scrub_log_text_parity.py). rules=None and
# "default" BOTH run the eleven-rule LOG_RULES_DEFAULT in canonical order
# (caller order is irrelevant): uri_userinfo, pg_detail_lines,
# auth_headers,
# cookie_headers, oauth_tokens, jwt_tokens, presigned_url_sigs, then the
# ONE conninfo pass, whose uri_query_creds / uri_query_creds_extended /
# libpq_conninfo_creds names select the anchor grammars and key sets
# (uri_query_creds is the [?&] anchor over the six shared credential
# names -- aws_secret_access_key, password, passphrase, passwd, pwd,
# sslpassword -- uri_query_creds_extended the SAME anchor over the
# extended ops-standard key set -- sig, api_key, sas_token, ... the
# shared six included -- and libpq_conninfo_creds the libpq/env `=`
# keyword lookbehind over the shared six, with optional horizontal
# whitespace around the `=` and single-quoted / double-quoted / unquoted
# values), then secret_tokens, the secret_impl high-precision grammars,
# spliced to ***. The userinfo pass runs in its widest mode when the opt-in
# uri_userinfo_full is selected: the WHOLE userinfo segment masks
# (scheme://***@host), so passwordless scheme://token@host authorities mask
# too, and selecting uri_userinfo alongside it changes nothing (widest mode
# wins). A passwordless authority's bare token is its own opt-in lane,
# uri_userinfo_passwordless: it masks scheme://token@host when no `:`
# precedes the userinfo-ending `@`, and runs fused with uri_userinfo
# (independent scans, overlap union) when both are selected. The auth-header pass
# combines `auth_headers` with the opt-in
# bare_bearer rule (a token-shaped bare Bearer <token> value: RFC 6750
# b64token run ending at end of text, Python whitespace, a structural closer
# (`,`, `;`, `'`, `"`, `)`, `]`, `}`, `>`), a punctuation delimiter that
# terminates a credential in prose (`!`, `?`, `#`, `&`, `|`), a literal
# escaped whitespace spelling (`\n`, `\r`, `\t`), a singly escaped quote, or
# a direct `:` that closes the phrase (end of text, whitespace, or escaped
# whitespace follows it) unless the run is itself a reserved `key:` anchor;
# assignment-anchor guards keep reserved header and key names; escaped-quote
# frame guards keep unframed challenge parameters; and a strong or hyphenated
# shape guard) and
# the opt-in auth_headers_extended rule (Authorization,
# Proxy-Authorization, and the flattened dump's proxy_authorization under the
# known AUTH_HEADER_SCHEMES table and the structural
# RFC 9110 #auth-param / opaque-token value grammar plus the eligible
# unknown-scheme arm: eligible unknown schemes, including RFC 9110 tchar
# punctuation such as _ . + ~, keep the scheme and mask the proved credential
# with credential-only atomic spans; known-table schemes keep the scheme;
# ambiguous opaque-shaped unknown candidates of at least sixteen bytes,
# including opaque-punctuation shapes the opaque arm claims, fail closed
# across the whole value with atomic whole-value spans while preserving clean
# trailing diagnostics, wrapper quotes, query cuts, and exact markers or
# correlation tokens; short plain lowercase single words stay unmasked unless
# quoted or listed, all four value frames, and the opt-in
# auth_headers_strict rule (the same names and frames,
# keeping known scheme prefixes and ending a bare known-scheme credential at
# the RFC 9110 single-credential boundary so trailing log prose survives,
# while nested known schemes, unclosed or quote-desynchronized strings,
# closer-led values, and glued non-boundary tails (compact `,`/`;` without a
# record tail or anchor, glued closers, quotes, or backslashes) fail closed,
# unknown-scheme #auth-param lists, bare comma-OWS lists, and quoted/mixed
# strict header lists mask whole (CustomScheme k1, k2, Authorization:
# "KEY_ONE", "KEY_TWO", Authorization: k1, "k2", and CustomScheme k1, "value"
# all -> ***), and any value no scheme vouches for masks
# whole too, including an unrecognized scheme word (authorization: granted
# -> authorization: ***) and a bare first token's following non-anchor field
# (opaque_tok status=500 -> ***, where earlier releases returned
# *** status=500; a recognized active credential-key anchor still ends the
# mask, opaque_tok access_token=secret -> *** access_token=*** when
# oauth_tokens is active and *** when it is not), while a single
# unquoted name=value first element preserves trailing logfmt fields
# (CustomScheme token=secret status=200 -> *** status=200), a comma-only
# value stays unchanged (,,), a padded token68 credential (abc= or abc==)
# masks class-wide, and ' and & never join an unknown scheme name; a valid PEM
# private-key header `-----BEGIN PRIVATE KEY-----` or
# `-----BEGIN <words> PRIVATE KEY[ BLOCK]-----` is preserved unconditionally.
# URL query parameters are bounded as URI-query fields across all three auth
# header names when immediately preceded by `?` or `&` with `=`. For recognized
# schemes and scheme-collapsed correlation tokens the bare value stops at ASCII
# or Python Unicode whitespace, literal \t, `&`, and record `,`/`;` boundaries
# while compact `,`/`;` stay value content. Unknown schemes and opaque or
# punctuation-led values fail closed through a closed quote, a structural
# closer, `&`, a logfmt field, or end of record, so GET
# https://x/v1?authorization=tok_secret rejected -> GET
# https://x/v1?authorization=***. Under auth_headers_strict and
# LOG_RULES_ALL, a bare unquoted-key frame holding a scheme-collapsed
# scrub_secrets correlation token whose head is in
# AUTH_HEADER_SCHEMES (Authorization: Bearer~<12 lowercase hex>) keeps clean
# trailing diagnostics, while quoted, escaped-quoted, double-escaped-quoted,
# wrapper-quoted, and quoted-key frames stay excluded; trailing text is a
# lexical boundary, not a certification that the remainder is benign, and
# glued material, a nested known scheme, a following emitted correlation
# token, a trailing *** prefix, and an inactive reserved anchor fail closed.
# Known-scheme single-token credentials across the auth-header lanes and bare
# scheme-collapsed correlation tokens under auth_headers_strict / LOG_RULES_ALL
# preserve a narrow whitespace-flanked `::` diagnostic tail whose status is a
# three-digit HTTP status 100..=599 followed by an existing clean boundary
# (Authorization: Bearer super_secret_token_987654321 :: 401 -> Authorization:
# Bearer *** :: 401). Under auth_headers_strict and LOG_RULES_ALL only,
# scheme-less and unknown-scheme values still mask whole (Authorization:
# opaque_tok :: 401 -> Authorization: ***); auth_headers and
# auth_headers_extended leave opaque_tok :: 401 unchanged, while
# auth_headers_extended masks a credential-shaped scheme-less token
# (opaque_tok_with_digit_123456 :: 401 -> *** :: 401). auth_headers,
# auth_headers_strict, and LOG_RULES_ALL fail closed on every other colon form
# each lane recognizes, with all colon and container-bracket protections
# intact, while auth_headers_extended keeps its existing single-token
# trailing-prose behavior for those other forms.
# Frame punctuation is read syntactically: an initial colon-glued or repeated
# `&` run masks (`Authorization: &mac=TOPSECRET123` -> `Authorization: ***`),
# while `=`-delimited query fields and spaced `& <field>` stay unchanged
# (`authorization=&next=1`, `Authorization: & status=200`). Container brackets
# are matched structurally on the line, so clean matched frames stay intact
# while orphan or excess leading closers fail closed (`Proxy-Authorization: ]
# mac=TOPSECRET123` -> `Proxy-Authorization: ***`; `(Authorization: ))
# status=200` -> `(Authorization: ***`); only a comma re-arms an opener of
# kind `(`, `[`, or `{` that just closed an item. Known-scheme leading commas
# mask across all schemes (`Authorization: Bearer , TOPSECRET123` ->
# `Authorization: Bearer ***`), and an empty initial semicolon no longer
# fabricates a mask (`Authorization: ;;` stays unchanged). `api_key_headers`
# shares the same punctuation, container, and empty-quote grammar: `x-api-key:
# ;;` stays unchanged while its pinned `x-api-key: ;&next=1` still masks to
# `x-api-key: ***&next=1`. A glued `; &<field>=<value>` or orphan
# `; ] <field>` tail fails closed (a
# spaced `; & <field>` stays prose). An immediately empty wrapper
# quote whose close glues credential content masks through the bare grammar
# (`{"msg": "Authorization: ""Zq9SecretMarker"}` -> `{"msg":
# "Authorization: ***"}`), closer-led empty-quote tails fail closed
# (`Authorization: ) "" status=200` -> `Authorization: ***`), and
# `Authorization: Bearer "" db prose` stays unchanged. The `;&<k>=<v>` shape
# (`Authorization: ;&mac=TOPSECRET123` -> `Authorization: ***&mac=TOPSECRET123`)
# and a resolved-prefix `&<k>=<v>` shape (`Authorization: Bearer Token
# &mac=TOPSECRET123` -> `Authorization: Bearer *** &mac=TOPSECRET123`) are
# explicit syntactic boundaries.
# Every other value-start and mid-value anchor (including post-quote and
# post-escape) is preserved only when its owning lane is active and the anchor
# satisfies that owner's complete-coverage grammar: Cookie:/Set-Cookie: with
# RFC 6265 `<cookie-name>=` for cookie_headers, an OAuth parameter key with a
# non-empty value for oauth_tokens, an API-key header for api_key_headers, and
# a nested auth header for auth_headers_strict. Partial owners (oauth_tokens and
# quoted/escaped-quoted cookie_headers) require a complete value at a safe
# boundary (EOF or EOL, an outer closer, a trailing non-anchor logfmt field,
# or a clean iterative anchor chain); multi-word, quoted, list, glued,
# non-query `&`, and dirty-chain tails fail closed at the outer lane.
# Reserved anchors rejected by their owning lane shadow generic logfmt field
# preservation. Payloads that fail the owning lane's grammar (e.g.
# `Authorization: Cookie: plainsecretvalue`, `Authorization: -----BEGIN secret123`,
# `Authorization: access_token=, secret123`) fail closed to `***`, and running
# auth_headers_strict or api_key_headers without its owning companion lane
# fails closed over foreign anchors (`Authorization: Cookie: sid=secret123` and
# `Authorization: access_token=prefix secret123` become `Authorization: ***`,
# `Authorization: Bearer x-api-key: secret123` becomes
# `Authorization: Bearer ***`, and `x-api-key: Cookie: sid=secret123` becomes
# `x-api-key: ***`); strict and API-key lanes gate nested
# Authorization/Proxy-Authorization/proxy_authorization strictly on
# auth_headers_strict being active, never on the legacy auth_headers lane,
# and never delegate legacy hyphen-prefixed or Unicode-folded auth headers.
# When auth_headers_strict is selected it completely
# subsumes auth_headers_extended, and paired with auth_headers it runs that
# lane only as a legacy complement outside strict-owned header frames,
# preserving hyphen-prefixed *Authorization: suffixes, CPython IGNORECASE
# Unicode-folded header names, standalone Bearer/Token/Basic credentials, and
# outer structural closers such as `)` under LOG_RULES_ALL; when an owning lane
# is active in the selected rules or in another builtin compiled into the same
# CompiledRedactor, non-strict auth scanners preserve that owner's valid
# anchors so it masks the following credential, and valid mid-value PEM
# private-key headers are preserved unconditionally across the auth and
# bare-Bearer lanes; a pre-existing `***` immediately before a preserved anchor
# keeps its exact width in one round; standalone auth_headers and
# auth_headers_extended with no companion owning lane keep their existing
# non-PEM behavior),
# and the opt-in
# bare_bearer_strict rule (the same boundaries and guards as bare_bearer, with
# a six-byte floor plus one alphanumeric instead of the two shape guards;
# prose tradeoff: Bearer credentials missing -> Bearer *** missing,
# bearer authentication required -> bearer *** required): every selected grammar scans the
# input and the union of their value spans is spliced, keeping the widest
# selected span across the active lanes on overlapping matches while ensuring
# a framed header value never hides a following bare-Bearer credential;
# bare_bearer and bare_bearer_strict remain independent lanes and both apply
# when selected together.
# Quote-aware frames across the auth-header, api_key_headers, cookie_headers,
# and oauth_tokens lanes scan maximal backslash runs by escape depth: 1 mod 4
# and 2 mod 8 closer runs preserve repr-escaped JSON outer quotes and sibling
# fields, 3 mod 4 and 6 mod 8 are inner escaped quotes, double-escaped OAuth
# parameter values mask whole from their opening \\" including nested quotes,
# and quoted OAuth subframes in escaped outer JSON preserve 3 mod 8 delimiter
# quotes and the outer 1 mod 4 closer. Literal \uXXXX escapes are never decoded, a trailing escaped
# backslash before safe logfmt keeps that field, and ambiguous unframed shell
# text after \\" fails closed through end of line. Basic auth_headers keeps
# its single-token grammar and does not parse #auth-param values, but quoted
# values and malformed closer/quote-led tails fail closed while genuine empty
# frames and ordinary trailing prose stay intact. cookie_headers masks
# comma-joined quoted cookie lists whole (Cookie: theme="dark",
# session=SECRETVALUE -> Cookie: ***), keeps a quoted-key record boundary
# (Cookie: theme="dark", "user": "ada" -> Cookie: ***, "user": "ada"),
# ends cleanly at real or literal newlines, and is fail-closed when a suffix
# is neither a continuation nor a record boundary (Cookie: theme="dark",
# status=500 -> Cookie: ***).
# The opt-in
# api_key_headers rule is its OWN pass, immediately after cookie_headers and
# before oauth_tokens: it masks the six x-goog-api-key / x_goog_api_key /
# x-api-key / x_api_key / api-key / api_key header values up to the strict
# bare or quoted record boundary (preserving trailing non-anchor logfmt fields
# and active-owner anchors with complete coverage; inactive or owner-declined
# reserved anchors fail closed and shadow logfmt preservation), and bare and
# quoted list elements mask across RFC 9110 comma-OWS separators and compact
# quoted/mixed lists (x-api-key: "KEY_ONE", "KEY_TWO" and x-api-key: k1, "k2"
# -> x-api-key: ***), while preserved ***/correlation-token prefixes traverse
# the list and closer-led lists such as x-api-key: k1, (k2), k3 stay readable.
# Empty elements inside a non-empty list mask
# with the list, while comma-only values and preserved *** or
# correlation-token prefixes stay unchanged in one round. With owning lanes
# paired, clean anchors delegate (`x-api-key: access_token=secret123` ->
# `x-api-key: access_token=***`, `x-api-key: Cookie: "sid=tok1"` ->
# `x-api-key: Cookie: "***"`), while partial tails fail closed
# (`x-api-key: access_token=prefix secret123` -> `x-api-key: ***`). URL query
# parameters are bounded across all six api_key_headers names when immediately
# preceded by `?` or `&` with `=` (value stops at ASCII or Python Unicode
# whitespace, literal \t, `&`, and record `,`/`;` boundaries while compact
# `,`/`;` stay value content; GET https://x/v1?api_key=tok_secret rejected ->
# GET https://x/v1?api_key=*** rejected). Leading literal \t/\n/\r
# whitespace stays outside the owner/auth mask (?api_key=\t***,
# ?authorization=\tBearer ***), while standalone conninfo and LOG_RULES_DEFAULT
# mask the whole token (?api_key=***). When api_key_headers is active,
# standalone, composed, or under LOG_RULES_ALL, it owns `[?&]api_key=` in the
# conninfo pass and advances past the exact owned value extent, so JSON and
# shell wrappers stay valid and compact JSON siblings still mask, while
# `?api_key=***` stays borrowed (out is s) with zero CompiledRedactor spans and
# LOG_RULES_DEFAULT, standalone uri_query_creds_extended, or standalone
# uri_query_creds_bare keep their existing owned one-span behavior (the
# shared-six uri_query_creds selection does not match api_key). The opt-in
# uri_query_creds_bare rule widens the same conninfo pass's query anchor to
# byte 0, so an index-0 key=/token=/auth=/pw=/secret= masks too. "all" and
# LOG_RULES_ALL add the nine opt-in lanes: pem_key_truncated,
# uri_userinfo_full, bare_bearer, uri_query_creds_bare,
# auth_headers_extended, uri_userinfo_passwordless, auth_headers_strict,
# bare_bearer_strict, and api_key_headers. A sequence selects
# exactly its names; [] is the
# identity; duplicates dedupe. An unknown name raises ValueError naming
# the accepted set; an unknown string preset raises ValueError naming the
# two presets. SECURITY POLICY: the
# repr-flattened DETAIL run is FAIL-CLOSED -- a delimiter miss (an
# unterminated repr, or one with text after the quote) scrubs through
# end of line, never left alone.
#
# Owner-anchor preservation follows the selected rules and, inside a
# CompiledRedactor, every builtin compiled into that redactor: the owning lanes
# are cookie_headers, oauth_tokens, api_key_headers, and auth_headers_strict,
# plus unconditional valid-PEM header protection. LOG_RULES_DEFAULT includes
# auth_headers, cookie_headers, oauth_tokens, and secret_tokens, so a default
# call turns `Authorization: Bearer Cookie: sid=secret123` into
# `Authorization: Bearer Cookie: ***` and
# `Authorization: Bearer access_token : secret123` into
# `Authorization: Bearer access_token : ***`, while
# `Authorization: Bearer x-api-key:secret123` and
# `Authorization: Bearer x-api-key=secret123` remain `Authorization: Bearer ***`
# because api_key_headers is opt-in. Separately composed same-stage or
# multi-stage builtins in a CompiledRedactor preserve each other's valid
# anchors just like LOG_RULES_ALL, while standalone compiled
# log:auth_headers/log:auth_headers_extended keep the standalone
# non-regression. Strict and API-key lanes never delegate legacy auth headers
# and gate nested Authorization strictly on auth_headers_strict. Each lane scan
# keeps one stack-allocated per-lane memo with two interval slots (one per
# query-field context) restricted to
# stateless unquoted OAuth spans, an exact last-candidate cache keyed by anchor
# context, cold-path BTreeMaps for multi-anchor chain verdicts, multi-step
# handoff chains, and nested legacy empty-header chains, two verified bare
# fail-closed record-suffix ranges, a shared two-slot
# verified prose-tail bank recording clean endpoints and negative-rejection
# ranges, and conninfo's line-scoped sibling-sequence verdict memo, keeping
# ordinary anchor paths linear and cold
# multi-anchor chains O(N log N), with no heap allocation on ordinary
# single-anchor paths; punctuation,
# container-bracket, and empty-quote handling is linear in the input, with
# container-frame work on an active line bounded by the furthest queried offset
# on that line, while cold multi-anchor handoff chains remain O(N log N),
# conninfo's line-scoped sibling-sequence memo adds its BTreeMap log factor,
# and strictly linear time is not claimed when inline memo span/range/map
# storage spills to sorted storage (including the cookie wrapper line index,
# which spills plain_spans to a sorted Vec and encoded to a BTreeMap, with
# logarithmic lookups past inline capacity), or when more than four concurrent
# strict-tail keys share one probe bank. The
# URI-query header boundary and narrow spaced status-tail walks are forward-only
# linear scans with bounded stack state, and active-owner `[?&]api_key=`
# conninfo delegation advances one monotonic cursor with one bounded
# owner-extent scan. Clean no-edit fixed points allocate nothing on a
# rule-free Cow::Borrowed path: standalone auth_headers_strict, api_key_headers,
# clean ?api_key=***, these walks, active-owner [?&]api_key= cursor advances,
# and unbracketed conninfo scans. Companion strict+legacy scans
# keep strict frames inline through eight frames and spill linearly above that,
# while plain bracketed conninfo lines allocate linearly through the
# line-scoped bracket index and multi-opener/nested lines additionally retain
# bounded line container views for escape arities 0..=8 (at most 9 O(N) builds
# per line, total O(N) work and retained memory) with O(log K) active-container
# lookups and line-scoped sibling-sequence memoization; arity above 8 fails closed.
# The bare_bearer and bare_bearer_strict reserved key guards stay
# unconditional rather than active-owner gated, a documented deferred
# boundary outside the active-owner anchor contract. In a colon-framed value
# `&` ends the value only before a complete active
# handoff, a non-anchor logfmt field, or an empty record tail; in an
# `=`-delimited query field a clean `&` ends the field, with a tail rejected
# by the active strict guard failing closed across the separator.
#
# Serialized multi-value header arrays (a quoted header key followed by `:`
# and `[`) are masked per string element in place across all eleven HTTP
# credential header names and the five lanes: cookie_headers (set-cookie /
# cookie; cookie-shaped elements mask, non-cookie prose is rescanned),
# api_key_headers, and the colon-only authorization, proxy-authorization, and
# proxy_authorization names in auth_headers, auth_headers_extended, and
# auth_headers_strict. Compact/pretty JSON, Python repr, depth-1 JSON-in-JSON,
# repr(json.dumps(...)), mixed json.dumps(repr(json.dumps(...))), and depth-2
# forms round-trip with JSON/Python scalars
# and preserved elements ("***", empty/whitespace strings, correlation tokens,
# valid PEM private-key headers) verbatim and other bare unquoted tokens
# failing closed to ***. Every emitted mask span is its own edit, and a prose
# element or bare-led comma list can emit more than one span: in a
# CompiledRedactor, allow_exact/allow_prefixes judge each emitted candidate
# span (credential-only for known-scheme auth lanes and unambiguous
# unknown-scheme non-strict candidates, whole-value for ambiguous or strict
# unknown-scheme candidates, element content for whole-element lanes),
# literal/template/token replacements apply per emitted
# span, and max_spans charges one edit per emitted span. Explicit out-of-scope
# deferrals: oauth_tokens arrays ({"access_token": ["t1", "t2"]}), Go
# fmt.Printf unquoted bracket syntax (map[Set-Cookie:[...]]) and bare unquoted
# `[` values (x-api-key: [k1]), Python tuple serialization
# ({'x-api-key': ('k1', 'k2')}), closer-led comma lists, the pre-existing
# scalar Basic auth_headers no-op span on Authorization: Bearer *** (including
# nested scalar headers reached via prose reentry), and arbitrary
# self-matching custom-replacement idempotence and caller replacement
# JSON-escaping.
#
# One call returns the stable, fully redacted value: the chain repeats
# over its own output until the value stops changing (capped at 32 whole
# rounds, with a value still changing at the cap failing closed to "***"),
# so callers never reapply the
# scrub. tors.scrub_log_text(s, rules) is s exactly when s is surrogate-free
# and no rule fires in any round (the *** fixed points fire and return a fresh,
# equal string).
# Composition with scrub_secrets: a value that is exactly one
# scrub_secrets correlation token (<head>~<digest>) is already the redacted
# form, so every value-masking rule leaves it verbatim; a value holding a
# token AND other material is still masked. A scheme-less or API-key header
# value keeps a leading redacted token and its clean boundary while masking
# the remaining value; a known-scheme credential ends at its own RFC 9110
# single-credential boundary; a bare unquoted-key frame holding a
# scheme-collapsed correlation token keeps clean trailing diagnostics, while
# quoted and wrapper frames stay excluded. Trailing text is a lexical
# boundary, not a certification that the remainder is benign, and glued
# material, a nested known scheme, a following emitted correlation token, a
# trailing *** prefix, or an inactive reserved anchor fails closed.
# A lone surrogate in text is neutralized 1:1 to U+FFFD (a match AROUND
# it still scrubs; the output is valid UTF-8); a surrogate in rules= is
# refused.
#
# max_input_chars caps the Unicode scalar values one call accepts;
# on_limit_exceeded picks the answer past it ("throw" raises ValueError with
# .kind == "input_limit_exceeded", "redact" returns overflow_replacement,
# default "***", without reading the text). The cap is checked from the str's
# own length before the UTF-8 borrow and enforced even for rules=[] (the
# identity lane still refuses an oversized text rather than echoing it). An
# overflow_replacement configured under "throw", or longer than 64 KiB, is
# refused.
#
# GIL note: detached_transform_surrogate_safe's shape (the rules= name
# walk under the GIL, the whole bounded multi-round pass under one
# detach).
def scrub_log_text(
    text: str,
    rules: LogRulePreset | Sequence[LogRuleName] | None = None,
    *,
    max_input_chars: int | None = None,
    on_limit_exceeded: LimitExceededAction = "throw",
    overflow_replacement: str | None = None,
) -> str: ...

# The `scrub_log_text` rule presets, in published name order: the exact
# membership `rules=None`/`rules="default"` (= LOG_RULES_DEFAULT) and
# `rules="all"` (= LOG_RULES_ALL, which adds the opt-in
# `pem_key_truncated` / `uri_userinfo_full` / `bare_bearer` /
# `uri_query_creds_bare` / `auth_headers_extended` /
# `uri_userinfo_passwordless` / `auth_headers_strict` /
# `bare_bearer_strict` / `api_key_headers` lanes)
# select.
# Passing a preset tuple back as `rules=` selects the same set.
LOG_RULES_DEFAULT: tuple[LogRuleName, ...]
LOG_RULES_ALL: tuple[LogRuleName, ...]

# Evasion-resistant character folding. The modes are closed sets, each a
# fixed table or transformation (no configuration). The table rules use
# tors's pinned Unicode 16.0.0 sets; the NFKC stages apply Unicode 17.0.0
# NFKC (`unicode-normalization` 0.1.25):
#   "minimal"           exactly U+200B..=U+200F, U+2060, U+FEFF, U+00AD.
#   "default_ignorable" exactly the 17 Default_Ignorable_Code_Point ranges.
#   "renderless"        everything that renders nothing: non-printable
#                       scalars (C0/C1 controls included; ASCII space is
#                       printable and kept), default-ignorables, the
#                       blank-width fillers, and the combining joiners.
#   "ascii_printable"   keeps only 0x20..=0x7E.
#   "nfkc_invisible"         drops "minimal", then per-scalar NFKC (and folds
#                            U+3002 to "." unless fold_fullstop=False).
#   "nfkc_default_ignorable" drops the 17 Default_Ignorable_Code_Point ranges
#                            (and any DI expansion product), then per-scalar
#                            NFKC and U+3002 like "nfkc_invisible", preserving
#                            ASCII whitespace, C0/C1 controls, literal U+FFFD,
#                            non-DI fillers, and Turkish İ/ı.
#   "nfkc_renderless"        drops everything that renders nothing plus literal
#                            U+FFFD (evasion fold), then per-scalar NFKC
#                            (dropping renderless expansions), folds the
#                            Turkish dotted/dotless I (U+0130/U+0131) to "i",
#                            and folds U+3002 like "nfkc_invisible".
#   "compact_alnum"          (FoldWithOffsetsMode only, not redactor FoldMode)
#                            separate non-normalizing search mode keeping only
#                            Unicode letters (Lu|Ll|Lt|Lm|Lo) and decimal
#                            digits (Nd) in input order; performs no NFKC
#                            normalization (fullwidth ＡＢＣ stays fullwidth
#                            and Nl Roman numerals like Ⅰ are dropped).
class FoldedText:
    """A folded text plus its offset maps back to the source string.

    Produced by ``fold_with_offsets``; frozen and not constructible.
    ``origins`` is a fresh list on each access (built in GIL-yielding chunks
    on multi-million-entry maps), or ``None`` when the fold
    reused the argument object (``.text is .original``, so folded indices are
    source indices) or when ``with_offsets=False`` was requested. A
    surrogate-bearing input carries the 1:1 map when offsets are requested:
    its text is a fresh string, never the argument.
    ``origin_ends`` is the whitespace-collapse companion: a fresh list, entry
    for entry with ``origins``, or ``None`` when every output character covers
    exactly its ``origins`` entry (nothing collapsed across several scalars)
    or when ``with_offsets=False`` was requested.
    """

    @property
    def original(self) -> str: ...
    @property
    def text(self) -> str: ...
    @property
    def origins(self) -> list[int] | None: ...
    @property
    def origin_ends(self) -> list[int] | None: ...
    def __init__(self) -> NoReturn: ...

# True iff the text holds a scalar that renders as something other than
# whitespace: empty, all-invisible, and all-space text answer False. A lone
# surrogate is not ink (neutralized 1:1 to U+FFFD, position classified
# non-printable), while a literal U+FFFD stays printable.
def has_visible_ink(text: str) -> bool: ...
# Deletes every scalar the mode's table marks as invisible. Identity
# return: tors.strip_invisible(s) is s exactly when s is surrogate-free and
# nothing was stripped.
# A lone surrogate is dropped by "renderless" and kept as U+FFFD by the
# other two modes; such an input always returns a fresh valid-UTF-8 string.
def strip_invisible(
    text: str,
    *,
    mode: Literal["renderless", "default_ignorable", "minimal"] = "renderless",
) -> str: ...
# Folds text under the mode and (by default) reports each output
# character's source index in .origins. fold_fullstop=None resolves to
# True for the NFKC modes ("nfkc_invisible", "nfkc_default_ignorable",
# "nfkc_renderless") and False for every other mode; passing True explicitly
# with a mode that does not own it raises ValueError.
# Three optional stage flags run after a base mode's filtering and (for the
# NFKC modes) normalization, in order: fold_typographic (unambiguous dashes
# and quotes), casefold (Unicode default full case folding), and
# collapse_whitespace (Python-whitespace runs to one ASCII space, without
# trimming). compact_alnum is a separate non-normalizing search mode rather
# than a composable stage: it does not NFKC-normalize fullwidth letters or
# Roman numerals, allows casefold (filtering letters and decimal digits after
# casefold so İ's combining dot is dropped), and refuses fold_fullstop,
# fold_typographic, and collapse_whitespace. An option the mode cannot carry
# raises ValueError with .kind == "refused".
# max_chars bounds the folded output's character count and raises ValueError
# with .kind == "char_limit_exceeded" at the cap (checked before every emitted
# scalar, including inside the per-scalar NFKC expansion loop, so an 18x
# U+FDFA expansion aborts instead of being materialized). Pure-ASCII input that
# the mode drops nothing from reuses
# the argument as .text (.text is text, .origins is None). A lone surrogate is
# neutralized 1:1 to U+FFFD and classified non-printable: the renderless/ascii
# modes drop it, the remaining modes keep the replacement, .text is never the
# surrogate-bearing argument, and requested origins carry the exact 1:1 map.
# A collapsed whitespace run spanning several scalars extends its output
# character's entry in .origin_ends, which unfold_spans reads to map the run's
# span onto the whole source run.
def fold_with_offsets(
    text: str,
    mode: FoldWithOffsetsMode = "nfkc_invisible",
    *,
    fold_fullstop: bool | None = None,
    max_chars: int | None = None,
    with_offsets: bool = True,
    casefold: bool = False,
    collapse_whitespace: bool = False,
    fold_typographic: bool = False,
) -> FoldedText: ...
# Maps spans found in folded.text back to spans in folded.original,
# accepting (start, end) tuples and {"start": int, "end": int, ...}
# dicts (extra keys preserved). Spans must be non-empty (start < end) and
# inside the folded text, with integer coordinates (bool is a TypeError);
# batches are capped at 2,000,000 spans (ValueError past the ceiling).
# Spans pass through unchanged for an identity fold (or a 1:1
# neutralized-surrogate copy that kept every scalar unchanged): a fold made
# with with_offsets=False that changed the text has no map, so this raises
# ValueError with .kind == "refused" rather than returning coordinates that
# point at the wrong source text. Anything else in the sequence is a
# TypeError. Mapping runs detached under py.detach, with GIL-yielding
# chunks across large input/output batches.
def unfold_spans(folded: FoldedText, spans: Sequence[Any]) -> list[Any]: ...
def nfc(text: str) -> str: ...
def nfd(text: str) -> str: ...
def nfkc(text: str) -> str: ...
def nfkd(text: str) -> str: ...
# Accent folding: NFC(NFD(text) minus General_Category=Mark), so "café" and
# "cafe" both fold to "cafe". Every mark category is dropped (Mn non-spacing
# marks, Mc spacing marks such as Indic vowel signs, Me enclosing marks such
# as a keycap's U+20E3); the decomposition is canonical only, so compatibility
# mappings (ligatures, width variants) are left alone. The fold recomposes,
# so Hangul syllables stay syllables rather than decomposing to jamo. Strict
# UTF-8: a lone surrogate raises UnicodeEncodeError. Identity return:
# tors.strip_accents(s) is s whenever the fold changes nothing.
def strip_accents(text: str) -> str: ...

# Raises ValueError when a decimal numeric reference's digit run exceeds
# sys.get_int_max_str_digits() (default 4300): the stdlib's own int-parse
# limit, with its exact message ("Exceeds the limit (4300 digits) for
# integer string conversion: value has 4301 digits; use
# sys.set_int_max_str_digits() to increase the limit"); the limit is read
# from the running interpreter once per call, so sys.set_int_max_str_digits()
# changes are honored on the next call. HEX references are exempt (base 16 is
# a power of two; the limit applies only to non-power-of-two bases).
def html_unescape(text: str) -> str: ...

# Deletes tags, comments, declarations, and the subtrees of drop_elements
# (None means the five defaults: noscript, script, style, svg, template); an
# empty sequence strips tags but keeps every element body; a non-empty
# sequence replaces the default set. An unclosed element in drop_elements
# consumes through end of input, unlike an ordinary unterminated tag, which
# stays literal. Validation: TypeError for a bare str,
# bytes, bytearray, a non-Sequence, or a non-str entry; ValueError for more
# than 256 names, a lone-surrogate name, or a name outside
# ^[A-Za-z][A-Za-z0-9-]*$.
# Fixed stage order: strip -> unescape once -> collapse whitespace. NOT a
# sanitizer: the scan runs before the decode, so "&lt;script&gt;" becomes the
# literal text "<script>". By default every deletion is "" (no separator),
# so "<b>Hel</b>lo" is "Hello"; layout-aware extraction is
# tors.documents.to_text.
# tag_separator inserts one separator (" " or "\n") between two surviving
# text spans that a deleted tag, comment, declaration, or dropped subtree
# separates; "" (the default) concatenates them. It is never leading or
# trailing, adjacent deletions coalesce into one separator, and inline
# boundaries separate too ("<b>Hel</b>lo" is "Hel lo"). Validation: TypeError
# for a non-str, UnicodeEncodeError for a lone surrogate, ValueError for any
# other value. "\n" is collapsed to " " by collapse_whitespace=True.
# unescape=True runs html.unescape's pass over surviving text only (decimal
# refs inside dropped elements or attributes never raise), and raises the
# same ValueError as html_unescape for an over-limit surviving decimal ref.
# collapse_whitespace=True collapses every str.isspace() run to one ASCII
# space with NO implicit trim (compose .strip() to trim).
# Identity return: the argument object itself when the output is byte-identical
# and the input is surrogate-free; a lone surrogate neutralizes 1:1 to U+FFFD
# and always returns a fresh valid-UTF-8 str.
def strip_html_tags(
    text: str,
    *,
    drop_elements: Sequence[str] | None = None,
    unescape: bool = True,
    collapse_whitespace: bool = False,
    tag_separator: Literal["", " ", "\n"] = "",
) -> str: ...
def grapheme_count(text: str) -> int: ...

# Extended grapheme clusters as (start, end) codepoint spans, so text[start:end]
# is the cluster. Clusters are denser than word segments on the same text, so
# this list marshals more tuples than word_bounds; grapheme_bounds_iter is the
# streaming answer, with the word_bounds_iter GIL model and single-thread rule.
def grapheme_bounds(text: str) -> list[tuple[int, int]]: ...
def grapheme_bounds_iter(text: str) -> Iterator[tuple[int, int]]: ...

# Word-boundary segments as (start, end) codepoint spans, so text[start:end] is
# the segment. filter="all" (the default) is the contiguous partition covering
# the whole text that joins back to the input; "non_whitespace" drops the
# segments that are entirely whitespace; "alphanumeric" keeps only the
# segments carrying an Alphabetic or Number codepoint (Other_Alphabetic marks
# and Nl/No numerals included; bare "_", punctuation-only segments, and the
# emoji scalars carrying neither property excluded).
# The filtered spans keep their order and leave gaps at the dropped segments.
# GIL note: the list is marshalled through the shared chunked helper, which
# releases the GIL every few milliseconds on large results and leaves each
# (int, int) tuple untracked by the cyclic GC.
def word_bounds(text: str, *, filter: WordFilter = "all") -> list[tuple[int, int]]: ...
# Single-thread only: holds a mutable native cursor (the class is not
# frozen) and must not be drained from two threads — a concurrent
# __next__ raises "RuntimeError: Already borrowed" (clean, no corruption);
# the Compiled* classes are the shareable ones (frozen + Arc).
def word_bounds_iter(text: str, *, filter: WordFilter = "all") -> Iterator[tuple[int, int]]: ...

# GIL note: the whole segmentation runs under one detached pass (the iterator
# fills its buffer under that same detach at construction and each __next__
# holds the GIL for a single 2-tuple). Sentence counts are ~1/22nd word
# counts on prose, so the list API's plain marshalling is proportionally cheaper
# here. UAX #29 rule-based segmentation only: no dictionary segmentation
# for spaceless scripts (Thai/Khmer/Burmese/Japanese); see docs/api.md.
def sentence_bounds(text: str) -> list[tuple[int, int]]: ...
def sentence_bounds_iter(text: str) -> Iterator[tuple[int, int]]: ...

# Decode bytes whose encoding is not known up front, one GIL-released pass
# over a precedence ladder: a leading BOM wins (four-byte UTF-32 markers
# before two-byte UTF-16 ones, since FF FE 00 00 is both) and is stripped;
# otherwise valid UTF-8 decodes zero-copy; otherwise a bounded chardetng
# guess (tld is its optional top-level-domain hint, in any natural spelling)
# decoded with encoding_rs. errors is the closed set decode_utf8 takes.
# return_encoding=True answers (text, encoding), where encoding shares
# detect_encoding's canonical label vocabulary plus the BOM-tier labels
# (UTF-16LE/UTF-16BE/UTF-32LE/UTF-32BE) that the full-buffer detect_encoding
# never reports; the heuristic tier guesses from a bounded 64 KiB sample where
# detect_encoding feeds the whole buffer, so the two are not value-equal. The
# default answers just the text.
@overload
def decode_auto(
    raw: bytes,
    *,
    errors: Literal["strict", "replace"] = "strict",
    tld: str | None = None,
    return_encoding: Literal[False] = False,
) -> str: ...
@overload
def decode_auto(
    raw: bytes,
    *,
    errors: Literal["strict", "replace"] = "strict",
    tld: str | None = None,
    return_encoding: Literal[True],
) -> tuple[str, str]: ...
def decode_utf8(raw: bytes, *, errors: Literal["strict", "replace"] = "strict") -> str: ...
def finalize_utf8(
    raw: bytes, *, errors: Literal["strict", "replace"] = "strict"
) -> tuple[str, str]: ...
def b64_encode_bytes(raw: bytes, *, urlsafe: bool = False, padding: bool = True) -> str: ...
def b64_decode(
    s: str,
    *,
    validate: bool = True,
    urlsafe: bool = False,
    padding: bool = True,
    strict_padding_bits: bool = False,
) -> bytes: ...
def utf8_is_valid(raw: bytes) -> bool: ...

# BOM-sniffing native order, or an explicit little/big order that never
# sniffs or strips a BOM: matching Python's "utf-16" vs "utf-16-le"/
# "utf-16-be" codec names exactly. No encode_utf16/finalize_utf16: encoding
# a trusted str carries none of the untrusted-bytes-parsing risk that
# motivates the decode side, and str.encode("utf-16-le") already covers it.
def decode_utf16(
    raw: bytes,
    *,
    errors: Literal["strict", "replace"] = "strict",
    byteorder: Literal["native", "little", "big"] = "native",
) -> str: ...
def utf16_is_valid(
    raw: bytes, *, byteorder: Literal["native", "little", "big"] = "native"
) -> bool: ...

# The RFC 8259 validity gate: True exactly when orjson.loads(data) would
# succeed -- the acceptance set is orjson 3.x's, not the stdlib's (three
# classes differ from json.loads: float-overflow literals reject -- 1e400
# and friends, where the stdlib hands back inf; NaN/Infinity/-Infinity
# reject; a leading UTF-8 BOM rejects), because the gate stands in front
# of a parse-and-discard consumer whose next step IS orjson.loads. Booleans
# only: invalid input answers False (the 1024-container depth cap, orjson's,
# included) -- nothing raises for invalid input; a wrong-TYPE argument
# (not bytes, not str) raises TypeError like the bytes-in surface.
#
# GIL note: utf8_is_valid's class for a bytes argument (zero-copy borrow,
# one detached scan, a bool return -- no marshalling class at all); a str
# argument pays the standard str-in borrow first under the GIL (zero-copy
# for ASCII or an already-cached UTF-8 view, a one-time O(input)
# materialization on the first non-ASCII call, cached on the object), then
# the scan detaches. No aio twin (see docs/async.md).
def json_is_valid(data: bytes | str) -> bool: ...

# A heuristic guess, not a validator: the intended pipeline is utf8_is_valid
# first, and detect_encoding only on bytes that already failed that check.
# Always returns some codec name (WHATWG Encoding Standard labels, e.g.
# "windows-1252" / "Shift_JIS" / "UTF-8": case-insensitively valid for
# bytes.decode()), never raises for well-formedness reasons. tld is an
# ASCII top-level-domain hint, accepted in any natural spelling ("jp",
# ".jp", "JP"); one that still trips the detector's precondition degrades
# to no hint.
def detect_encoding(raw: bytes, *, tld: str | None = None) -> str: ...

# GIL note (the plain-Vec list-return marshalling class): the diff itself runs
# with the GIL released, but building the returned list constructs one 5-tuple
# per opcode under the GIL: O(number of opcodes), measured ~0.1-0.15 µs/op (a
# ~10-15 ms hold above the ping floor for the 103,421-opcode 12 MiB
# shuffled-pair cell in tests/test_gil_release.py; see docs/performance.md
# for the measured band).
#
# deadline_ms bounds the whole call (default None = the unbounded diff,
# unchanged). The Myers search's work on hard inputs (few anchorable unique
# records, e.g. a character-level permutation) grows superlinearly with size
# (measured on the dev box, ambient load 2.6-3.7: 50k chars 0.32 s, 200k
# 3.67 s, 400k 13.81 s, 1M 183.6 s, roughly ~n^2; see docs/performance.md
# for the ladder). On expiry the
# incomplete result is discarded and TimeoutError is raised naming the
# elapsed cost and the deadline; the exception is constructed after the GIL
# is reacquired, so nothing raises from inside the GIL-released region. A
# non-positive or non-finite value raises ValueError before any work runs.
def diff_opcodes(
    a: str, b: str, *, deadline_ms: float | None = None
) -> list[tuple[str, int, int, int, int]]: ...

# GIL note: identical to diff_opcodes' classes: the whole line split +
# Myers search runs with the GIL released (the deadline_ms budget checked
# inside the detached region; TimeoutError constructed after the GIL is
# reacquired), and the return marshalling constructs one 5-tuple per line
# opcode with interned tag strings (op[0] is "equal" holds, exactly as it
# does for difflib's own tuples). Indices address lines in '\n'-only
# tokenization shape (a.split("\n")-with-terminators-reattached, each line
# keeping its \n, the last may lack one) — not str.splitlines(keepends=True),
# which additionally breaks on \r: a bare \r is not a break here, so a
# \r-only file is one line, not several; a line diff's op count sits far
# below its char-level twin's. See docs/api.md for the full contract.
def diff_opcodes_lines(
    a: str, b: str, *, deadline_ms: float | None = None
) -> list[tuple[str, int, int, int, int]]: ...

# GIL note: the find_patterns argument shape over a dict: one GIL-held walk
# borrowing each key and value, then scan + splice (single-key maps scan
# directly with `str::match_indices` without building an automaton; multi-key
# maps build the automaton, scan, and splice) with the GIL released, then
# either the identity return (no key matched, or the net effect is the
# identity: tors.replace_many(s, m) is s exactly when s is surrogate-free and
# tors.replace_many(s, m) == s) or the O(output) string marshalling. Lone
# surrogates in `text` neutralize 1:1 to U+FFFD at the boundary (keys and
# values stay strict UTF-8). No list-shape class: the return is one string.
# Leftmost-longest semantics (not re.sub's leftmost-first), non-overlapping,
# replacements never re-scanned; dict order cannot matter.
def replace_many(text: str, replacements: dict[str, str]) -> str: ...

# GIL note (the plain-Vec list-return marshalling class, again): the automaton
# build, the scan, and the byte→char offset conversion all run with the GIL
# released, but building the returned list constructs one 3-tuple of ints per
# match under the GIL: O(number of matches). See docs/performance.md and
# tests/test_gil_release.py for the measured sparse/dense bands.
def find_patterns(patterns: list[str], text: str) -> list[tuple[int, int, int]]: ...

# GIL note: the streaming spelling of find_patterns: the whole search
# (pattern-list walk, automaton build, scan, byte→char conversion) fills an
# internal buffer under one GIL-released pass at construction, and each
# __next__ holds the GIL only for a single 3-tuple of ints. The streaming
# answer to the list shape's O(matches) tuple-marshalling caveat (~13 ms
# held per 100k matches in the list shape). Same sequence as the list API,
# pinned.
def find_patterns_iter(patterns: list[str], text: str) -> Iterator[tuple[int, int, int]]: ...

# GIL note: the count spelling of find_patterns: the same
# leftmost-longest, non-overlapping search answering just the number, with
# no match vector (the list spelling materializes ~250 MiB of matches on a
# 100 MiB dense corpus just to answer "how many") and no byte→char pass
# (counting is offset-free). count_matches(p, t) == len(find_patterns(p, t)),
# pinned. A single int return: no marshalling class at all.
def count_matches(patterns: list[str], text: str) -> int: ...

# The escape-parity byte scan: an occurrence of needle at offset i counts
# only when the maximal run of b"\\" immediately before i has EVEN length
# (0 is even, so an occurrence at offset 0 counts); an odd run means the
# run's backslash pairs escape each other and the leftover one escapes the
# occurrence's first byte, so the occurrence is literal text. The
# motivating case is JSON's \u0000: a real NUL codepoint and the literal
# six-character text render byte-ambiguously (the literal contains the
# escape at +1, behind one backslash), and PostgreSQL jsonb rejects only
# the real one (SQLSTATE 22P05) — parity settles it without re-parsing.
#
# BYTES IN, BYTE OFFSETS OUT — read this twice: find_unescaped's return
# indexes the haystack's BYTES, never str codepoints. Over multibyte UTF-8
# content the byte offset and the decoded text's character offset are
# different numbers (find_patterns needed a byte→char mapping for exactly
# this confusion; this API has none because the input is bytes and the
# contract is byte-space end to end: haystack[i:i + len(needle)] is the
# needle). find_unescaped returns -1 when no live occurrence exists
# (bytes.find's own sentinel, kept over Optional[int] deliberately).
# Rejected (odd-run) hits advance the scan one byte past the hit, not
# past the whole match, so self-overlapping needles stay correct. An empty
# needle raises ValueError("empty needle") (it would match at every
# position, the find_patterns empty-pattern rationale). Exactly bytes on
# both arguments (bytearray/memoryview/str -> TypeError): the bytes-in
# surface's zero-copy immutable-borrow contract. No JSON knowledge lives
# in the functions: parity is the mechanism, "needle is an escape
# sequence" is the caller's reading of it.
#
# GIL note: utf8_is_valid's class exactly — two zero-copy PyBytes borrows,
# the whole scan under one py.detach, bool/int returns so no marshalling
# class exists, and no error path past the empty-needle ValueError (which
# fires under the GIL, before the detach). Ceiling-only heartbeat budget;
# no aio twin (a memchr-class scan at document scale is a
# sub-heartbeat-floor call).
def contains_unescaped(haystack: bytes, needle: bytes) -> bool: ...
def find_unescaped(haystack: bytes, needle: bytes) -> int: ...

# The scan surface's pinned companion: the UTF-8 byte length of a
# str — len(s.encode("utf-8")) with the copy taken out. The count a
# caller wants when a size cap sits in front of a store (an enqueue
# path's idempotency-key/scope byte caps per enqueue, the terminal's re-encode
# of a serialized result of up to 64 KiB per success — a double pass:
# the byte count existed inside the serializer's output and was
# discarded by the .decode()). Companion, not standalone: it ships in
# the scan family's binding module with the same harness patterns, and
# honest sizing says the win is large inputs and hot paths only.
#
# Cache semantics (the deliberate implementation: the standard str-in
# borrow, not hand-rolled UCS arithmetic — a Rust &str IS its UTF-8
# bytes, so the core is one field read): ASCII is a zero-copy alias, so
# the call is O(1) with no allocation; a non-ASCII input's FIRST call —
# exactly the cold-cache case — materializes and caches the UTF-8 view
# on the str object (a CPython-internal cache, not a Python-visible
# bytes, filled by this borrow and by any earlier str-in tors call on
# the same object, read but never filled by encode: a prior
# len(s.encode()) does not warm it) — encode-parity cost, no
# Python-visible object; repeat calls on the same object are O(1),
# strictly better than len(s.encode()), which re-copies every call.
#
# Error parity: a str holding lone surrogates raises UnicodeEncodeError —
# CPython's own error from the borrow (the same exception encode raises,
# attributes included); no tors-side error path exists.
#
# GIL note: a single int return (no marshalling class); the call's only
# O(n) work is the borrow itself — the first non-ASCII call's
# materialization is GIL-held (the standard str-in first-call class),
# under the 10ms ping floor at 12 MiB; utf8_byte_len deliberately does
# not detach (its whole body is the borrow, and a detach bracketing no
# work starves a co-resident loop's heartbeat). No aio twin (an
# O(1)-to-borrow call needs no thread hop).
def utf8_byte_len(s: str) -> int: ...

# The interop twin (the "len() to bytes" pair's other half): the
# UTF-16 byte length of a str — 2 bytes per BMP codepoint, 4 per astral
# codepoint (the surrogate pair) — len(s.encode("utf-16-le")) with the
# 2n copy taken out. The world that caps in these units: UTF-16 is the
# code-unit world of JavaScript, Java, Windows, and .NET (an astral
# emoji is length 2 in JS), so column caps (NVARCHAR), wire caps, and
# interop size checks there are UTF-16 bytes.
#
# Implementation: the utf8 twin's standard str-in borrow (NOT
# hand-rolled UCS arithmetic, NOT FFI) plus derived arithmetic over the
# UTF-8 view — 2 * (#codepoints + #astral), both counts byte classes
# (lead bytes; 4-byte leads 0xF0..=0xF4) — one pass, no allocation; the
# corners:
# no astral codepoints -> exactly 2 * len(s) for ALL BMP text (where
# the UTF-8 byte count diverges on CJK and combining marks), pure
# ASCII -> 2 * the UTF-8 byte count, and every answer is even.
#
# Cache semantics: the utf8 twin's exactly (same borrow, same
# CPython-internal UTF-8 view cache): ASCII is a zero-copy alias; a
# non-ASCII input's FIRST call — exactly the cold-cache case —
# materializes and caches the view (encode-parity cost, GIL-held; a
# prior encode does not warm it: encode reads the cache and never fills
# it); repeat calls borrow zero-copy and pay only the detached
# byte-class scan.
#
# Surrogates: REFUSAL PARITY with the replaced expression, measured —
# the strict encode("utf-16-le") raises UnicodeEncodeError on lone
# surrogates exactly like encode("utf-8") ("surrogates not allowed"),
# so utf16_byte_len refuses the same strings the expression itself
# refuses. The tors error is the str-in borrow's own (the crate-wide
# contract, every str-argument tors function's lane): .encoding "utf-8"
# (the flavor of the step that fails, materializing the UTF-8 view),
# where the expression's error says "utf-16-le". The stdlib's
# errors="surrogatepass" mode WOULD encode them (one unit each) — a
# mode tors deliberately does not offer.
#
# ⚠ Breaking differences from len(s.encode("utf-16-le")): (1) the
# error's .encoding is "utf-8", not "utf-16-le" (encoding-label switch
# for callers matching on it); (2) on a multi-surrogate run the
# borrow's (start, end) names the whole run (utf-8 whole-run span) where
# the utf-16-le error reports only the first unit (first-unit span);
# (3) errors="surrogatepass" is unsupported. See docs/api.md.
#
# Overflow: 2 * (codepoints + astral) is checked, and unreachable for
# real inputs on every width (a &str is at most isize::MAX bytes and
# the count sum never exceeds one per byte, so the doubled answer is at
# most 2 * isize::MAX, which fits usize on 32-bit and 64-bit alike):
# OverflowError is the loud refusal if that invariant ever breaks.
#
# GIL note: a single int return (no marshalling class); the GIL-held
# residue is the borrow (the cold-cache first call's materialization,
# under the 10ms ping floor at 12 MiB), and the detach carries the
# real O(n) scan (memchr-class, sub-floor). No aio twin (the residue
# is the borrow alone; the scan detaches).
def utf16_byte_len(s: str) -> int: ...

# GIL note (the CompiledLemmaDict discipline, over the search surface): the
# pattern list compiled once (one detached build at construction), then
# every call is the free function's scan classes minus the per-call
# automaton build: one Arc refcount bump, the scan under one detach, the
# same marshalling as the free spelling. Logically immutable after construction
# (the lazy overlapping automaton's OnceLock is the only interior state), so
# sharing one across many calls and threads is sound (the *_iter objects are the
# opposite: single-thread, see word_bounds_iter). The replace spellings validate the
# replacements dict at call time (values change per call; the automaton is
# the compiled part): it must key exactly the compiled pattern set, every
# pattern paired with a value and no others (ValueError otherwise, naming
# the unknown keys and the missing count), which is what makes
# cp.replace_many(text, m) == tors.replace_many(text, m) hold by
# construction in the default case-sensitive mode. The empty pattern list
# compiles (its scans find nothing)
# and then accepts only the empty dict. Argument contracts otherwise match
# the free functions' exactly (list-of-str patterns at construction, the
# empty-pattern-string ValueError, lone surrogates neutralized 1:1 to
# U+FFFD in `replace_many`/`replace_many_masked`/`replace_all`'s `text` while
# patterns, keys, values, `mask`, `replacement`, and
# `contains`/`find`/`find_iter`/`find_overlapping`/`count`
# stay strict UTF-8,
# and the one-character mask rule on the masked spelling). `replace_all`
# takes no dict at all: one replacement for every compiled pattern, spliced
# with the same options and identity contract, so it pays none of the
# key-validation work.
class CompiledPatterns:
    """A pattern list compiled once: the `re.compile()` answer to the free
    search spellings' per-call automaton build. Build once, reuse across
    many calls (a fixed vocabulary over a document pipeline) instead of
    rebuilding the same automaton every call. Immutable once built.

    ``case_insensitive=True`` selects ASCII-only folding, while
    ``case_fold="unicode"`` (which requires ``case_insensitive=True``)
    selects Unicode simple case folding. Under either mode, replacement
    keys are compared through their canonical form: two distinct keys that
    fold to the same compiled pattern are refused with ``ValueError``
    rather than one value being dropped by dict order.

    ``word_boundaries=True`` matches whole words only
    (``(?<!\\w)LITERAL(?!\\w)``), so ``"C++"`` matches in ``"use C++ here"``
    but not in ``"C++17"``. Boundaries compose with either folding mode.

    ``contains(text)`` is the membership question
    (``contains(t) == bool(find(t)) == (count(t) > 0) ==
    bool(find_overlapping(t))``) answered without resolving or collecting
    the matches, while ``find_overlapping(text)``
    reports every occurrence of every pattern, the overlapping ones included,
    ascending by ``(start, end, pattern_index)`` — ``find`` reports only the
    non-overlapping leftmost-longest subset. ``find_overlapping``'s
    ``max_matches`` is the largest list the caller accepts: ``None`` (the
    default) is unbounded, and a value answers exactly that list while it
    holds at most that many occurrences, raising ``ValueError`` with
    ``.kind == "match_limit_exceeded"`` as soon as one more exists instead of
    materializing an unbounded list.

    ``replace_all(text, replacement)`` is the uniform replacement spelling:
    ``replace_many`` with one value for every compiled pattern, so it takes
    no dict and pays no per-call key validation while keeping the same
    configured options and identity contract."""

    def __init__(
        self,
        patterns: list[str],
        *,
        case_insensitive: bool = False,
        case_fold: KeyCaseFold = "ascii",
        word_boundaries: bool = False,
    ) -> None: ...
    def __len__(self) -> int: ...
    def __repr__(self) -> str: ...
    def contains(self, text: str) -> bool: ...
    def find(self, text: str) -> list[tuple[int, int, int]]: ...
    def find_iter(self, text: str) -> Iterator[tuple[int, int, int]]: ...
    def find_overlapping(
        self, text: str, *, max_matches: int | None = None
    ) -> list[tuple[int, int, int]]: ...
    def count(self, text: str) -> int: ...
    def replace_many(self, text: str, replacements: dict[str, str]) -> str: ...
    def replace_all(self, text: str, replacement: str) -> str: ...
    def replace_many_masked(
        self, text: str, replacements: dict[str, str], mask: str = "*"
    ) -> str: ...

class CompiledRegex:
    """One caller-supplied pattern compiled once through the Rust ``regex``
    crate: linear-time, ReDoS-proof matching and literal replacement, the
    answer to ``re.compile`` for a pattern that did not come from the same
    commit as the text it scans. Build once, reuse across calls and threads
    (the object is frozen; every scan clones the compiled program).

    The accepted syntax is the ``regex`` crate's: no backreferences and no
    lookaround (both are refused at parse time, which is exactly what makes a
    hostile pattern a bounded ``O(m * n)`` cost instead of exponential
    backtracking). Capture groups are accepted in patterns but not exposed, so
    ``replace_all``'s ``replacement`` is literal: ``$1``, ``$$``, and ``\\1``
    are the characters they spell.

    ``start`` is a codepoint offset (``0..=len(text)``); a match never starts
    before it, while anchors and word boundaries still see the whole text. An
    empty match at the previous match's end is not reported (the engine's own
    ``find_iter`` rule; Python's ``re`` reports it).

    ``max_matches`` fails closed (``ValueError`` with
    ``.kind == "match_limit_exceeded"``) as soon as one more match exists, so
    a caller names the largest batch it will accept rather than discovering
    it. ``replace_all`` also refuses an output past 32 MiB before allocating.

    ``size_limit`` and ``dfa_size_limit`` are ceilings as well as settings:
    ``None`` selects the documented maximum (10 MiB and 2 MiB), a larger
    value raises ``ValueError`` with ``.kind == "invalid_argument"``, and
    ``0`` keeps the engine's own meaning.

    GIL: compilation and every scan release the GIL for the whole native
    pass; ``find_spans`` builds its list in GIL-yielding chunks on large
    lists."""

    def __init__(
        self,
        pattern: str,
        *,
        case_insensitive: bool = False,
        multi_line: bool = False,
        dot_matches_new_line: bool = False,
        size_limit: int | None = None,
        dfa_size_limit: int | None = None,
    ) -> None: ...
    @property
    def pattern(self) -> str: ...
    def __repr__(self) -> str: ...
    def is_match(self, text: str, *, start: int = 0) -> bool: ...
    def search(self, text: str, *, start: int = 0) -> tuple[int, int] | None: ...
    def find_spans(
        self, text: str, *, start: int = 0, max_matches: int = 100_000
    ) -> list[tuple[int, int]]: ...
    def replace_all(
        self, text: str, replacement: str, *, max_matches: int = 100_000
    ) -> str: ...

class CompiledRedactor:
    """A declarative redaction spec compiled once: zero regex, automaton walks
    whose ordinary anchor paths are linear with no heap allocation for the
    per-lane memo; cold multi-anchor and nested legacy empty-header chains are
    ``O(N log N)``, deferred ``api_key`` owner/fallback suppression adds its
    sort/partition factor, compiled strict-auth candidate-frame canonicalization
    and suppression in same-stage strict/companion compositions or allowlisted
    fused strict presets add their bounded factor, and per-arity conninfo line
    container views cover escape arities ``0..=8`` (at most 9 ``O(N)`` builds per
    line, total ``O(N)`` work and retained memory) plus ``O(log K)``
    active-container lookup, failing closed above arity 8. Strictly linear time
    is not claimed when inline memo span/range/map storage spills to sorted
    storage (including the cookie wrapper line index, which spills ``plain_spans``
    to a sorted ``Vec`` and ``encoded`` to a ``BTreeMap``, with logarithmic
    lookups past inline capacity), or when more than four concurrent strict-tail
    keys share one probe bank. The object is immutable and
    shareable across threads. The rules are
    the direct mapping schema (``Rule``/``Seg``/``Replace`` are typed
    builders for it), and every scan method releases the GIL; the span-report
    dict lists (``find_spans``, ``find_spans_folded``, ``scrub_report``) are
    built through the shared chunked marshalling, yielding the GIL every ~7ms
    on large reports.

    ``default_replace`` is the replacement used by rules that carry no
    ``replace`` field (``None`` means the ``"***"`` literal). Compilation
    enforces at most 256 rules and 64 KiB of total rule-spec text (counting
    ``overflow_replacement``), and refuses an empty or non-ASCII custom
    charset. ``salt=None``
    salts ``Token`` replacements with the frozen default tag; ``salt=""``
    selects unsalted digests. ``text`` is total over any ``str``: a lone
    surrogate is neutralized 1:1 to ``U+FFFD`` (spans stay exact argument
    character indices; printability-sensitive fold modes treat the neutralized
    surrogate as non-printable, while ``nfkc_invisible`` and
    ``nfkc_default_ignorable`` retain ordinary ``U+FFFD`` behavior).
    Every integer limit and spec numeric field is parsed through the shared
    binding-parser ceiling ``0..=u32::MAX`` (4294967295): negative or
    above-``u32::MAX`` values are refused with ``ValueError`` before any
    narrower semantic cap (such as ``max_rounds``' ``1..=32``) applies.
    ``max_rounds`` (``1..=32``, default ``1``) bounds how many value-changing
    passes may run over the four stages. One round is the single pass every
    earlier release shipped; a larger value repeats the stages until a round
    makes no changing edits (cancelling edits across or within stages do not
    count as converged), which is what converges a chain of rules whose later
    stage feeds an earlier one. A scan still changing after its last round
    raises ``ValueError`` with ``.kind == "round_limit_exceeded"``. Later rounds
    ignore an edit whose replacement reproduces the source bytes, so a rule
    that re-matches its own output is reported and charged once. Later rounds
    are bounded by a growth ceiling rather than ``max_input_chars``, so a
    multi-round output may be longer than ``max_input_chars`` admits. Raise
    ``max_rounds`` when one of your rules has to read another's output; the
    built-in ``log:*`` chain in ``scrub_log_text`` already reapplies itself
    until the text stops changing. A compiled redactor unions the active
    anchor-owning families of all its compiled builtin rules at compile time
    and threads that union into each builtin scan, so separately composed
    same-stage or multi-stage builtins preserve each other's valid auth-header
    anchors just like ``log:all``; each rule keeps its own name, label, stage,
    priority, replacement, and allowlists, and a standalone compiled
    ``log:auth_headers`` or ``log:auth_headers_extended`` keeps the standalone
    non-regression. In a same-stage strict-auth composition
    (``log:auth_headers_strict`` or ``log:all`` paired with
    ``log:auth_headers``, ``log:auth_headers_extended``, or ``log:default`` in
    the same stage),
    a companion candidate is suppressed only after each rule's own allowlist
    and validator filters, and only when it lies in a strict-owned header frame
    with a surviving strict candidate or is completely covered by a surviving
    strict candidate; an uncovered companion prefix or suffix survives. When staging
    rules across passes, place
    credential rules (``log:bare_bearer``, ``log:bare_bearer_strict``,
    ``log:auth_headers``, ``log:auth_headers_extended``,
    ``log:auth_headers_strict``, ``log:api_key_headers``, and ``secret:*``
    rules) in the same stage
    as, or an earlier stage than, ``pii:contact_phone``: ``pii:contact_phone``
    includes the ``+``-anchored international matcher, so running it in an
    earlier stage can split a ``b64token`` credential (leaving a trailing
    suffix unredacted) or break ``log:auth_headers_extended``'s and
    ``log:auth_headers_strict``'s scheme-less
    opaque-token recognition (leaving the credential body exposed), whereas
    placing them in the same or an earlier stage masks the whole credential.

    On the ``log:*`` builtin lanes, every emitted mask span of a serialized
    multi-value header array is its own edit: allowlists judge each emitted
    candidate span (credential-only for known-scheme auth lanes and
    unambiguous unknown-scheme non-strict candidates, whole-value for ambiguous
    or strict unknown-scheme candidates, element content for whole-element
    lanes; a prose element or bare-led comma list can emit more than one span),
    literal/template/token replacements apply per
    emitted span, and ``max_spans`` charges one edit per emitted span.

    ``max_input_chars`` caps the Unicode scalar values one scan accepts
    (lone surrogates and astral scalars each count one), checked before the
    text is scanned. ``on_limit_exceeded`` selects what a scan past a limit
    answers: ``"throw"`` raises, while ``"redact"`` answers fail-closed —
    ``scrub``/``scrub_folded`` return ``overflow_replacement`` (default
    ``"***"``, independent of ``default_replace``) and
    ``contains``/``contains_folded`` return ``True``. Because ``"***"`` is
    also the default rule replacement, configure a distinct
    ``overflow_replacement`` (such as ``"[too long]"``) if callers need to
    distinguish overflow from a normal redaction. The round limit follows the
    same policy on the scrub methods, while span reports (``find_spans``,
    ``find_spans_folded``, ``scrub_report``) always raise because a report
    cannot be fabricated from a scan that did not converge. Classifications
    and unresolved span reports inspect only the original input and do not run
    later rounds.

    Every ``ValueError`` raised by ``CompiledRedactor`` carries a ``.kind``
    attribute: ``"refused"``, ``"input_limit_exceeded"``,
    ``"span_limit_exceeded"``, ``"char_limit_exceeded"``, or
    ``"round_limit_exceeded"``.
    """

    def __init__(
        self,
        rules: Sequence[RedactorRule],
        *,
        default_replace: str | Mapping[str, Any] | None = None,
        salt: str | None = None,
        max_spans: int | None = None,
        max_input_chars: int | None = None,
        max_rounds: int = 1,
        on_limit_exceeded: LimitExceededAction = "throw",
        overflow_replacement: str | None = None,
    ) -> None: ...
    def __len__(self) -> int: ...
    def __repr__(self) -> str: ...
    def scrub(self, text: str) -> str: ...
    def contains(self, text: str) -> bool: ...
    def matched_labels(self, text: str) -> list[str]:
        """The sorted, deduplicated labels of the rules that fire, each rule's
        ``label`` (its ``name`` when the spec set none).

        When the compared calls complete within their configured budgets,
        non-empty exactly when ``contains(text)`` is ``True`` and equal to the
        labels ``find_spans(text, resolve_overlaps=False)`` reports. Distinct
        from ``scrub_report(text)["counts"]``, which is keyed on the rule name.
        Always raises on a limit overflow, even under
        ``on_limit_exceeded="redact"`` (where ``contains`` returns ``True``),
        and does not consult ``max_spans``.
        """
        ...
    def find_spans(
        self, text: str, *, resolve_overlaps: bool = True
    ) -> list[RedactorSpan]: ...
    def scrub_report(self, text: str) -> RedactorReport: ...
    def scrub_folded(
        self,
        text: str,
        *,
        mode: FoldMode = "nfkc_invisible",
        fold_fullstop: bool | None = None,
        max_chars: int | None = None,
    ) -> str:
        """Scrub ``text`` with evasion folding: scans both raw and folded lanes,
        unfolds folded matches to source coordinates, and unions both so folding
        never drops a match the raw scan would catch. Monotonic over ``scrub``
        across all stages and rounds: when an earlier folded edit consumes a
        later anchor, boundary, or replacement-created trigger, the raw
        obligation is projected fail closed over the surviving window so the
        overlap collapses to the replacement instead of exposing the tail."""
        ...
    def contains_folded(
        self,
        text: str,
        *,
        mode: FoldMode = "nfkc_invisible",
        fold_fullstop: bool | None = None,
        max_chars: int | None = None,
    ) -> bool:
        """True if any rule matches either the raw or folded lane (monotone over
        ``contains``: folding never turns a raw hit into a miss)."""
        ...
    def matched_labels_folded(
        self,
        text: str,
        *,
        mode: FoldMode = "nfkc_invisible",
        fold_fullstop: bool | None = None,
        max_chars: int | None = None,
    ) -> list[str]:
        """``matched_labels`` extended by the fold: the labels of the rules that
        fire over the raw text or the folded text.

        When the compared calls complete within their configured budgets,
        non-empty exactly when ``contains_folded`` is ``True`` and equal to
        ``find_spans_folded(..., resolve_overlaps=False)``'s labels. Always
        raises on a limit overflow, even under ``on_limit_exceeded="redact"``
        (where ``contains_folded`` returns ``True``), and does not consult
        ``max_spans``.
        """
        ...
    def find_spans_folded(
        self,
        text: str,
        *,
        mode: FoldMode = "nfkc_invisible",
        fold_fullstop: bool | None = None,
        max_chars: int | None = None,
        resolve_overlaps: bool = True,
    ) -> list[RedactorSpan]:
        """The spans ``scrub_folded`` replaces, in character indices of ``text``,
        so ``text[span["start"]:span["end"]]`` is the matched substring. With
        ``resolve_overlaps=True`` (the default), overlap resolution is per
        stage across the staged splice and includes the fail-closed projected
        obligations from earlier stages and rounds, so cross-stage spans can
        overlap in input coordinates; within a stage, overlapping candidates
        merge into a fail-closed union except same-value ``context``
        (``redact_target="value"`` with non-empty values sharing a value start)
        or exact-value capture-targeting ``kv`` alternatives, where the ranked
        winner keeps its own geometry unless an incompatible candidate joins
        the cluster or a non-alternative frame-preserving winner fails capture
        coverage (except an exact same-span full-match override against a
        non-empty capture, which applies only within one lane and never to a
        projected obligation). A nested log-builtin candidate that starts at
        its anchor frame's value boundary is dropped when an outranking
        surviving log-builtin candidate fully covers that anchor frame and
        either covers the nested candidate whole or ends at a ``&`` query
        separator before its fail-closed tail, matching the canonical ordered
        chain erasing the nested anchor. A fold-only candidate never forms a same-value
        alternative with a raw-lane or projected obligation, so mixed clusters
        fall back to the fail-closed union; a projected raw-shadow obligation
        keeps its authority when it outranks a competing candidate and a
        candidate that displaces it must cover the obligation's capture, while
        an equal-priority fold-widened alternative may replace the raw winner
        only when its capture covers the losing capture.
        ``resolve_overlaps=False`` runs an input-only, no-splice diagnostic
        scan over the raw and folded lanes separately (not
        necessarily a superset of resolved mode) and does not add projected
        obligations. Deletion gaps immediately before or after a match widen
        the span through the gap."""
        ...

class CompiledKeyMatcher:
    """A compiled sensitive-key matcher over metadata key paths
    (``http.request.header.authorization``), immutable and shareable. Keys
    (and any ASCII letters in ``separators``) are matched
    ASCII-case-insensitively by default (``case_insensitive=True``). ``key``
    is total over any ``str``: a lone surrogate is neutralized 1:1 to
    ``U+FFFD`` before matching, and it is never a separator, so it cannot
    close a ``token`` segment.

    ``case_fold`` selects the case-folding alphabet ``case_insensitive``
    uses. ``"ascii"`` (the default) folds ``A-Z`` only; ``"unicode"`` folds
    every scalar by Unicode 17.0.0 simple case folding (``CaseFolding.txt``
    statuses ``C`` and ``S``) plus the ``U+0130``/``U+0131`` to ``i``
    tailoring CPython's ``re.IGNORECASE`` applies, so ``ſ``/``s``, ``K``/``k``,
    ``İ``/``i``, ``ı``/``i``, and every Cyrillic, Greek, and Latin Extended
    pair match. Full folding is excluded (``ß`` does not match ``ss``, ``ﬁ``
    does not match ``fi``), and there is no normalization. Folding is
    fold-first: registered keys are folded, then separator recognition runs in
    folded coordinates while camelCase boundaries stay the raw ASCII
    transitions. ``case_fold="unicode"`` with ``case_insensitive=False`` is
    refused, and an unknown spelling raises ``ValueError`` carrying
    ``.kind == "refused"``.

    Two opt-in segmentations widen what a key match may cover.
    ``split_camel_case`` acts in ``segment`` mode, the only mode it accepts:
    it treats an ASCII camelCase boundary (``L -> U``, ``D -> U``,
    ``U -> UL``) as a virtual separator, so ``api`` matches inside
    ``userApiKey``, and it alone lifts the non-empty ``separators``
    requirement (``separators=""`` then leaves the camelCase boundaries as
    the only segmentation). ``separator_equivalence`` acts in ``exact`` and
    ``segment`` mode: it treats every ``separators`` byte as the first one, so
    a registered ``api_key`` matches ``api-key`` and ``api.key`` in ``exact``
    mode (and ``x-api-key`` and ``x.api.key`` in ``segment`` mode, where
    prefixed segments match; in ``exact`` mode the whole key must still equal
    a registration, so ``x-api-key`` misses). In ``substring`` mode it is
    refused, because every offset matches there and a separator spelling
    carries no boundary meaning. With both on in ``segment`` mode, a
    registered ``api_key`` also matches ``xApiKey``. ``exact_keys`` stay
    whole-key literals either way.

    Compilation enforces budgets of at most 4,096 total keys across ``keys``
    and ``exact_keys`` (``MAX_KEY_MATCHER_KEYS``) and at most 65,536 UTF-8
    bytes across ``keys``, ``exact_keys``, and ``separators``
    (``MAX_KEY_MATCHER_BYTES``), raising ``ValueError`` when exceeded. Every
    ``ValueError`` raised by ``CompiledKeyMatcher`` carries a ``.kind``
    attribute from the taxonomy shared with ``CompiledRedactor``: ``"refused"``
    for the configuration and validation errors above, and
    ``"input_limit_exceeded"`` for a query past ``max_input_chars``.

    ``max_input_chars`` caps the Unicode scalar values one query may hold,
    measured on the argument's own code-point count (a lone surrogate counts
    one, an astral character counts one) before any UTF-8 copy is built, so a
    lying ``str.__len__`` cannot defeat it. ``on_limit_exceeded`` selects what a
    query past the cap answers: ``"throw"`` (the default) raises
    ``ValueError`` carrying ``.kind == "input_limit_exceeded"``, while
    ``"match"`` fails closed for ``is_sensitive`` (answers ``True`` without
    scanning) and still raises for ``matching_key`` under both policies,
    because a matched key name can never be fabricated from a text that was
    not examined. The defaults leave a matcher unbounded and throwing, so a
    matcher that does not ask for a limit behaves exactly as before."""

    def __init__(
        self,
        keys: Sequence[str],
        *,
        match_mode: RedactorMatchMode = "segment",
        separators: str = "._-",
        exact_keys: Sequence[str] | None = None,
        case_insensitive: bool = True,
        split_camel_case: bool = False,
        separator_equivalence: bool = False,
        case_fold: KeyCaseFold = "ascii",
        max_input_chars: int | None = None,
        on_limit_exceeded: KeyMatcherLimitExceededAction = "throw",
    ) -> None: ...
    def matching_key(self, key: str) -> str | None: ...
    def is_sensitive(self, key: str) -> bool: ...
    def __len__(self) -> int: ...
    def __repr__(self) -> str: ...

class Seg:
    """Builders for one ``segment``/``context`` value segment (pure data
    constructors for the direct mapping schema; the engine validates)."""

    def __init__(self) -> None: ...
    @staticmethod
    def literal(
        value: str, *, case_insensitive: bool = False, capture: bool = False
    ) -> dict[str, Any]: ...
    @staticmethod
    def run(
        charset: RedactorCharsetName | dict[str, Any],
        *,
        min: int = 1,
        max: int | None = None,
        maximal: bool = True,
        capture: bool = False,
    ) -> dict[str, Any]: ...
    @staticmethod
    def digits(
        min: int, max: int | None = None, *, capture: bool = False
    ) -> dict[str, Any]: ...
    @staticmethod
    def delimited(
        delim: str,
        charset: RedactorCharsetName | dict[str, Any],
        *,
        min_parts: int = 1,
        max_parts: int | None = None,
        min_part_len: int = 1,
        max_part_len: int | None = None,
        trailing_delim: bool = False,
        capture: bool = False,
    ) -> dict[str, Any]: ...
    @staticmethod
    def repeat(
        item: dict[str, Any],
        *,
        min: int,
        max: int,
        sep: str | None = None,
        capture: bool = False,
    ) -> dict[str, Any]: ...

class Replace:
    """Builders for one rule's ``replace`` descriptor."""

    def __init__(self) -> None: ...
    @staticmethod
    def literal(value: str) -> dict[str, Any]: ...
    @staticmethod
    def template(template: str) -> dict[str, Any]: ...
    @staticmethod
    def token(prefix: str | None = None) -> dict[str, Any]: ...
    @staticmethod
    def drop() -> dict[str, Any]: ...
    @staticmethod
    def mask_capture(mask: str = "***") -> dict[str, Any]: ...

class Rule:
    """Builders for one rule mapping, one per rule kind (pure data
    constructors for the direct mapping schema; the engine validates)."""

    def __init__(self) -> None: ...
    # ``builtin`` is ``<namespace>:<rule>`` or one of the seven preset spellings
    # ``"log:default"``, ``"log:all"``, ``"secret:default"``,
    # ``"secret:all"``, ``"pii:default"``, ``"pii:structured"``, and
    # ``"pii:all"``. A preset is ONE rule, counts once against the 256-rule
    # budget, and names every match with ``name``/``label``. On
    # ``log:api_key_headers`` and ``log:auth_headers_strict``, ``allow_exact``
    # matches the whole candidate atomically while ``allow_prefixes`` splits
    # bare comma-OWS list elements only when a prefix matches the whole
    # candidate from its start (a later-element-only prefix fails closed and
    # masks whole). Bare-first comma-OWS lists split so non-exempt elements are
    # judged separately, while quoted values, frame-led bare values, and
    # leading ``#auth-param`` lists stay atomic. On every ``log:*`` builtin
    # lane, allowlists judge each emitted candidate span of a serialized
    # multi-value header array (credential-only for known-scheme auth lanes and
    # unambiguous unknown-scheme non-strict candidates, whole-value for
    # ambiguous or strict unknown-scheme candidates, element content for
    # whole-element lanes; a prose element or bare-led comma list can emit more
    # than one span). The engine refuses any
    # other spelling with ``ValueError`` naming the accepted set.
    @staticmethod
    def builtin(
        name: str,
        builtin: str,
        *,
        allow_prefixes: Sequence[str] = (),
        allow_exact: Sequence[str] = (),
        allow_case_insensitive: bool = False,
        label: str | None = None,
        priority: int = 0,
        stage: int = 0,
        replace: str | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]: ...
    @staticmethod
    def prefix(
        name: str,
        prefixes: Sequence[str],
        *,
        min_tail: int = 8,
        max_tail: int | None = None,
        maximal: bool = True,
        tail_charset: RedactorCharsetName | dict[str, Any] = "token",
        case_insensitive: bool = False,
        left_boundary: RedactorBoundaryName | dict[str, Any] = "token",
        right_boundary: RedactorBoundaryName | dict[str, Any] = "none",
        escape_carveouts: bool = False,
        validator: RedactorValidator | None = None,
        allow_prefixes: Sequence[str] = (),
        allow_exact: Sequence[str] = (),
        allow_case_insensitive: bool = False,
        label: str | None = None,
        priority: int = 0,
        stage: int = 0,
        replace: str | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]: ...
    @staticmethod
    def segment(
        name: str,
        segments: Sequence[dict[str, Any]],
        *,
        case_insensitive: bool = False,
        left_boundary: RedactorBoundaryName | dict[str, Any] = "word",
        right_boundary: RedactorBoundaryName | dict[str, Any] = "word",
        validator: RedactorValidator | None = None,
        allow_prefixes: Sequence[str] = (),
        allow_exact: Sequence[str] = (),
        allow_case_insensitive: bool = False,
        label: str | None = None,
        priority: int = 0,
        stage: int = 0,
        replace: str | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]: ...
    @staticmethod
    def context(
        name: str,
        phrases: Sequence[str],
        value_segments: Sequence[dict[str, Any]],
        *,
        sep_chars: str = " \t:#-.",
        max_sep_bytes: int = 8,
        case_insensitive: bool = True,
        left_boundary: RedactorBoundaryName | dict[str, Any] = "word",
        right_boundary: RedactorBoundaryName | dict[str, Any] = "word",
        redact_target: Literal["value", "full"] = "value",
        validator: RedactorValidator | None = None,
        allow_prefixes: Sequence[str] = (),
        allow_exact: Sequence[str] = (),
        allow_case_insensitive: bool = False,
        label: str | None = None,
        priority: int = 0,
        stage: int = 0,
        replace: str | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]: ...
    @staticmethod
    def literals(
        name: str,
        literals: Sequence[str],
        *,
        case_insensitive: bool = False,
        left_boundary: RedactorBoundaryName | dict[str, Any] = "none",
        right_boundary: RedactorBoundaryName | dict[str, Any] = "none",
        validator: RedactorValidator | None = None,
        allow_prefixes: Sequence[str] = (),
        allow_exact: Sequence[str] = (),
        allow_case_insensitive: bool = False,
        label: str | None = None,
        priority: int = 0,
        stage: int = 0,
        replace: str | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]: ...
    @staticmethod
    def kv(
        name: str,
        keys: Sequence[str],
        *,
        key_match: RedactorMatchMode = "exact",
        separators: str = "._-",
        anchors: Sequence[RedactorAnchor] = ("query", "conninfo"),
        allow_spaces: bool = False,
        quote_modes: Sequence[RedactorQuoteMode] = ("single", "double", "unquoted"),
        case_insensitive: bool = True,
        split_camel_case: bool = False,
        separator_equivalence: bool = False,
        case_fold: KeyCaseFold = "ascii",
        preserve_key: bool = True,
        validator: RedactorValidator | None = None,
        allow_prefixes: Sequence[str] = (),
        allow_exact: Sequence[str] = (),
        allow_case_insensitive: bool = False,
        label: str | None = None,
        priority: int = 0,
        stage: int = 0,
        replace: str | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """A ``key = value`` shape over ``=``/``:`` delimiters.

        An exempt ``kv`` match skips its entire value span, and an unquoted
        value runs until ASCII whitespace (space, ``\\t``, ``\\n``, ``\\r``),
        ``&``, ``;``, ``,``, ``"``, or ``'`` (not ``:`` or ``=``), so
        ``allow_prefixes=["vault:"]`` on ``password=vault:x:api_key=secret``
        exempts the entire run without re-examining the nested
        ``api_key=secret`` pair inside that rule. Prefer ``allow_exact`` or
        separate rules when untrusted ``:``/``=``-adjacent text can follow an
        allowlisted prefix.
        """
        ...
    @staticmethod
    def url(
        name: str,
        *,
        schemes: Sequence[str] = ("http", "https"),
        allow_hosts: Sequence[str] = (),
        allow_prefixes: Sequence[str] = (),
        allow_exact: Sequence[str] = (),
        allow_case_insensitive: bool = False,
        label: str | None = None,
        priority: int = 0,
        stage: int = 0,
        replace: str | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """A whole RFC 3986 ASCII URL token whose scheme is in ``schemes``
        (``1..=32`` schemes of at most ``64`` ASCII bytes each; default
        ``("http", "https")``).

        ``allow_hosts`` (``0..=128`` entries) names hosts whose whole URL
        tokens stay in the clear. The exemption is security-sensitive: a URL
        carrying userinfo is never exempt, and a folded scan judges the host on
        the original text. Omit a list field to take its default; an explicit
        ``None`` is refused. A whole URL defines no capture, so ``validator``,
        a ``capture`` field, and ``Replace.mask_capture()`` are refused.
        """
        ...

# GIL note: the grapheme_count precedent for the word segmenter: a single
# int return (no marshalling class), the whole scan GIL-released, and O(1)
# memory where len(word_bounds(text)) materializes the full tuple list.
# word_count(t) == len(word_bounds(t)) for every filter, pinned.
def word_count(text: str, *, filter: WordFilter = "all") -> int: ...

# GIL note: word_count's shape over sentences: single int, O(1) memory,
# sentence_count(t) == len(sentence_bounds(t)), pinned.
def sentence_count(text: str) -> int: ...

# CommonMark §4.5 fenced code blocks, hand-rolled (not a Markdown parser
# dependency): (language, code, start, end) tuples in document order.
# start/end are Python str index (codepoint) offsets of the block's raw
# span; language is the info string's first word or None; code has the
# fence's own indentation (0-3 leading spaces) stripped from each content
# line. lang= filters to an exact (case-sensitive) language match. An
# unterminated fence still yields a block, running to end of input.
# Narrower than full CommonMark: no indented code blocks, no
# tab-expansion of indentation.
#
# GIL note: the whole scan runs with the GIL released; the return
# marshalling is O(blocks) tuples.
def extract_code_blocks(
    text: str, lang: str | None = None
) -> list[tuple[str | None, str, int, int]]: ...

# If text, trimmed of leading/trailing whitespace, is exactly one fenced
# code block (including the unterminated-fence case), return its dedented
# code content; otherwise return text unchanged (not even
# whitespace-trimmed). tors.strip_code_fences(s) is s exactly when s is not
# the single-fenced-block case.
#
# GIL note: the detached_transform shape shared by normalize/nfc/etc: str-in
# argument borrow, the scan with the GIL released, then either the original
# object back (zero marshalling) or the O(output) unwrapped string.
def strip_code_fences(text: str) -> str: ...

# textwrap.dedent(text), byte-for-byte: the longest common leading
# whitespace-run string (tabs and spaces are distinct characters: "  x"
# and "\tx" share no margin) is stripped from every line, and
# whitespace-only lines normalize to empty. tors.dedent(s) is s exactly
# when tors.dedent(s) == s.
#
# GIL note: detached_transform's shape, the same as strip_code_fences.
def dedent(text: str) -> str: ...

# Repair malformed JSON (the LLM-output shape: missing commas/quotes/
# brackets, truncated values, stray prose, comments, Python-isms) and
# return the repaired document as a string, re-serialized to json.dumps'
# canonical form exactly like the json_repair port this implements
# (upstream: mangiucugna/json_repair, MIT): valid-but-noncanonical input
# normalizes; the nothing-recoverable sentinel renders as the bare empty
# string. Whole-input single-fence payloads unwrap first via the CommonMark
# fence grammar (~~~, longer closers, indented fences included).
#
# GIL note: the whole repair (strict fast path, repair parser, schema
# alignment, validator) runs with the GIL released; the residue is the
# schema-argument walk plus the O(output) string marshalling.
#
# deadline_ms (default None = unbounded) bounds the whole repair the way
# diff_opcodes' deadline_ms does: a positive-finite-or-None budget validated
# up front, TimeoutError on expiry ("<spelling> deadline exceeded: elapsed
# Xms > deadline_ms Yms"). The clock starts at the top of the call: the
# fence pre-pass consumes the budget, and the json.loads fast-path attempt,
# the repair parser (dispatch loop, number/comment/whitespace runs, buffer
# edits, lookahead scans), the missing-opening-object-brace probe (in both
# strict and non-strict modes), and the schema alignment layer all sample
# it. Work that finishes before a check observes expiry returns normally; a
# stage that observes expiry raises TimeoutError rather than finishing.
# It is a DoS backstop for the quadratic empty-object span classifier shared
# with upstream json_repair (the duplicate-key and escaped-object buffer
# edits and the backslash-run string scan are linear); when a schema is
# passed it also bounds the schema alignment layer (key-remap ladder,
# union/type-union retries, coercion, fill, validation, and string-container
# unwrapping, including the salvage unwrap's nested repair which inherits
# the caller's budget). A bounded abort, not a speed-up; a completing parse
# is byte-identical whether or not a deadline is set. The bound is soft (the
# tight loops sample the clock 1-in-256, re-tightened after every O(n)
# splice/scan) and bounds CPU time, not native stack growth (runaway
# continuation, retry, and fenced-block recursions are depth-guarded
# separately). With no deadline, the valid-JSON fast path performs no clock
# reads (only predictable no-meter branches); the repair parser pays one
# predicted branch per dispatch turn (~+6% worst-case on a multi-MB
# skip_json_loads parse); set adds <=2%. Applies to all three spellings.
def repair_json(
    s: str,
    *,
    skip_json_loads: bool = False,
    ensure_ascii: bool = True,
    strict: bool = False,
    # a pydantic v2 model (class or instance) is also accepted
    schema: dict[str, Any] | bool | JsonSchemaModel | None = None,
    salvage: bool = False,
    locale: str | dict[str, str] | None = None,
    deadline_ms: float | None = None,
) -> str: ...

# The loads-mode spelling: the repaired document as decoded objects, the
# json.loads drop-in (the "" sentinel, not None, when nothing is
# recoverable). No ensure_ascii (no serialization happens).
#
# GIL note: the repair itself runs detached; the GIL-held residue is the
# uninterrupted O(result) object-tree construction (built directly, not through
# word_bounds' chunked slice_to_list path) plus the schema-argument walk.
def repair_json_loads(
    s: str,
    *,
    skip_json_loads: bool = False,
    strict: bool = False,
    # a pydantic v2 model (class or instance) is also accepted
    schema: dict[str, Any] | bool | JsonSchemaModel | None = None,
    salvage: bool = False,
    locale: str | dict[str, str] | None = None,
    deadline_ms: float | None = None,
) -> dict[str, Any] | list[Any] | str | int | float | bool | None: ...

# The diagnostics spelling: the loads-mode value plus the structured action
# log: a list of {action, path, detail, from, to, suggestion} dicts (the
# last three None when unused) over the closed action vocabulary
# (coerce/fill/insert_default/remap_key/suggest/drop_property/drop_item/
# unwrap_string/wrap_array/fill_required/format_date/skip_fragment/
# map_array_to_object/unwrap_root_array). Schema-free calls return an empty
# list in v1 (parser-level narration is a follow-up).
#
# GIL note: the loads shape plus O(diagnostics) dict construction.
def repair_json_diagnostics(
    s: str,
    *,
    skip_json_loads: bool = False,
    strict: bool = False,
    # a pydantic v2 model (class or instance) is also accepted
    schema: dict[str, Any] | bool | JsonSchemaModel | None = None,
    salvage: bool = False,
    locale: str | dict[str, str] | None = None,
    deadline_ms: float | None = None,
) -> tuple[
    dict[str, Any] | list[Any] | str | int | float | bool | None,
    list[RepairAction],
]: ...


class JsonRepairer:
    """The stateful incremental repairer for LLM token streams: the
    streaming surface over the same repair semantics ``repair_json``
    applies whole-text. Feed the token stream through ``push`` chunk by
    chunk (each call O(chunk), one pass, no re-parse of prior chunks: the
    total work is linear in the total bytes at any chunk size, where a
    per-chunk whole-text re-parse is quadratic); ``snapshot`` renders the
    current state closed into valid JSON at any point (the live-preview
    shape); ``end`` finalizes: the pending token resolves, the open
    string closes with its quote, the open containers close with their
    own brackets (the truncated-output heal: ``'{"a": "hel'`` ends as
    ``'{"a": "hel"}'``).

    The repair semantics match the whole-text engine's on the classes a
    stream can decide incrementally (delimiter normalization, missing
    separators, bare words and Python literals, the number rollback
    lanes, comments, tuples, mismatched closers, the truncation heal);
    the documented decisions and divergences (there is no ``tru`` ->
    ``true`` healing: the engine's own partial semantics decide) live in
    docs/api.md's ``tors.JsonRepairer`` section. The output is canonical
    ``json.dumps``-parity text, so ``end()`` is byte-identical to
    ``repair_json`` on the same total text whenever the machine's parse
    agrees with the engine's, which the chunk-boundary sweep suite pins
    at every split position.

    Single-thread ownership (mutable native state): one repairer per
    stream, like a file object. ``end`` is idempotent; ``push`` after
    ``end`` raises ``ValueError``; ``reset`` restores a fresh state for
    the pooled-repairer reuse story.

    **Async**: the sync class is the streaming surface and needs no aio
    twin: each ``push`` is O(chunk) microseconds (a token, a line), so a
    per-push ``asyncio.to_thread`` hop would cost more than the work on
    every call (the exact shape docs/async.md's KiB-scale guidance
    warns against), and the caller's loop is free anyway: push is a
    plain sync call inside the async token loop. A whole-text async
    repair already exists as ``tors.aio.repair_json``; for a
    co-scheduled or CPU-heavy stream, wrap the WHOLE consume loop (not
    each push) in ``asyncio.to_thread`` in the caller's code.
    """

    def __init__(self, *, ensure_ascii: bool = True) -> None:
        """``ensure_ascii`` is ``repair_json``'s serialization knob:
        every char above ``~`` escapes as ``\\uXXXX`` (astral chars as
        surrogate pairs) when true; non-ASCII passes through verbatim
        when false."""
        ...

    def push(self, chunk: str) -> str:
        """Feed one chunk; return the text THIS call newly emitted (the
        repaired delta: canonical JSON with the stream's open state still
        open). The pending token and not-yet-emitted cases return "".
        Raises ``ValueError`` past the 200-container nesting cap (the
        engine's own message; ``reset()`` before reuse) and after
        ``end()``.

        GIL note: the whole machine pass runs detached; the GIL-held
        residue is the O(delta) string return."""
        ...

    def end(self) -> str:
        """Finalize the stream: resolve the pending token, close the open
        string and every open container (the truncated-output heal), and
        return the final text. Idempotent; the empty string means nothing
        recoverable (the ``repair_json`` sentinel convention).

        GIL note: the close-time render runs detached; the residue is
        the O(document) string return."""
        ...

    def snapshot(self) -> str:
        """The current state rendered closed: valid (loadable) JSON at
        every point of the stream, non-destructive: pushing continues
        exactly as if it had not run, and ``snapshot() == end()`` on the
        same prefix (pinned).

        GIL note: the render runs detached; the residue is the
        O(document) string return."""
        ...

    def reset(self) -> None:
        """Drop all state: a fresh repairer for the next document (also
        the recovery from a nesting-cap ``ValueError``)."""
        ...

    def __repr__(self) -> str: ...


# Truncate to at most max_chars codepoints, cutting at the last word (or,
# boundary="sentence", sentence) boundary at or before max_chars: composing
# the crate's own word_bounds/sentence_bounds segmentation, not a new
# algorithm. Every cut point is also grapheme-cluster-safe: a word/sentence
# boundary that would split a cluster (e.g. Thai SARA AM, combining accents,
# ZWJ emoji sequences) is never used, so a combining mark is never separated
# from its base character. If no boundary fits at or before max_chars (a
# single word/sentence longer than the budget, or max_chars == 0), the
# fallback is a hard cut at the largest grapheme boundary <= max_chars
# (still cluster-safe, so it can land short of max_chars when the budget
# would otherwise split a cluster); the result never exceeds max_chars
# codepoints either way. In "word" and "sentence" modes the cut point is
# then trimmed of trailing whitespace, whole whitespace clusters only: the
# trim never ends the result mid-cluster (a Prepend plus a no-break space is
# one cluster, and its non-whitespace half keeps it whole). In "grapheme"
# mode the cut is positional at the largest grapheme-cluster boundary <=
# max_chars with no marker and no trailing-whitespace trim. max_chars < 0
# and an unrecognized boundary both raise ValueError.
# tors.truncate_to_bounds(s, n, boundary) is s exactly when s already has
# <= n codepoints.
#
# GIL note: detached_transform's shape: the prefix segmentation scan and cut
# run with the GIL released, then either the original object back (zero
# marshalling) or the O(output) truncated string.
def truncate_to_bounds(
    text: str,
    max_chars: int,
    boundary: Literal["word", "sentence", "grapheme"] = "word",
) -> str: ...

# Truncate text to at most max_bytes UTF-8 bytes (the wire/storage budget
# shape), appending ellipsis verbatim after the kept prefix. This is a byte
# budget, not a codepoint one: three CJK codepoints are nine bytes, so a text
# whose codepoint count fits can still be truncated here. The default
# boundary, "grapheme", is a positional, cluster-safe hard cut at the largest
# extended grapheme-cluster boundary whose byte offset fits the prefix budget
# (max_bytes - utf8_byte_len(ellipsis)), with no word/sentence awareness and
# no trailing-whitespace trim. "word" and "sentence" cut at the largest
# cluster-safe UAX #29 word/sentence boundary that fits, then trim trailing
# pure-whitespace grapheme clusters (whole clusters only, so the trim never
# ends the prefix mid-cluster). Every mode keeps whole grapheme clusters in
# the prefix: combining accents, Thai SARA AM, ZWJ emoji sequences, and
# regional-indicator flag pairs are never split, and the result never exceeds
# max_bytes bytes. That guarantee covers the kept prefix in the original text:
# ellipsis is appended byte for byte without normalization or re-segmentation,
# so a bare combining mark or ZWJ can join the final kept cluster rather than
# standing alone. The caller owns the marker's shape.
# "grapheme", "word", and "sentence" stop once the byte budget is exceeded
# (O(budget) prefix work on "grapheme" and pure-ASCII "word"). "word" reads
# at most two non-WB4 codepoints of right context, so an Extend/Format/ZWJ run
# at the cut can extend that lookahead. "sentence"
# skips segmentation on terminator-free ASCII prefixes and otherwise segments
# a bounded slice ending at the first character past the last in-budget
# cluster boundary (within that slice it still inherits upstream SB8's
# quadratic scan on pathological long space/close runs after "." / ATerm);
# only SB8's right-context check after an ATerm can look past the slice,
# stopping at the first lowercase or blocker character (a long run of
# SB8-neutral characters there is still scanned).
# tors.truncate_to_bytes(s, n, boundary, ellipsis) is s exactly when
# utf8_byte_len(s) <= n, so the identity fast path does not trigger on
# non-ASCII text whose UTF-8 encoding exceeds n even when its codepoint count
# fits. Once truncation is required, an ellipsis longer than max_bytes yields
# "" (no result can fit) and an ellipsis of exactly max_bytes is returned on
# its own. max_bytes < 0 and an unrecognized boundary both raise ValueError; a
# lone surrogate in text or ellipsis raises UnicodeEncodeError.
#
# GIL note: detached_transform's shape: the prefix segmentation and cut run
# with the GIL released, then either the original object back (zero
# marshalling) or the O(output) truncated string.
def truncate_to_bytes(
    text: str,
    max_bytes: int,
    boundary: Literal["word", "sentence", "grapheme"] = "grapheme",
    ellipsis: str = "",
) -> str: ...

# Truncate text from the left to a suffix of at most max_chars codepoints,
# cutting at the earliest word (default), sentence (boundary="sentence"), or
# extended grapheme-cluster (boundary="grapheme") boundary at or after
# len(text) - max_chars rather than mid-word/mid-sentence, and never
# mid-grapheme-cluster. In "word" and "sentence" modes every cut point is
# intersected with extended grapheme-cluster boundaries and must sit before
# the last non-whitespace cluster so trailing whitespace segments do not
# collapse an oversized word to empty; if no such boundary fits, the fallback
# is the smallest grapheme-cluster boundary >= len(text) - max_chars (still
# cluster-safe; an oversized final cluster that cannot fit yields ""). Leading
# pure-whitespace grapheme clusters at the cut point are then trimmed (whole
# whitespace clusters only, keeping mixed clusters such as " \u0301" or
# "\u0600\u00a0" intact). In "grapheme" mode the cut is positional at the
# smallest grapheme-cluster boundary >= len(text) - max_chars with no marker
# and no leading-whitespace trim. "grapheme" and "word" run in strictly O(N)
# time (O(max_chars) segmentation on pure-ASCII "word"); "sentence" delegates
# to unicode-segmentation's forward UAX #29 sentence iterator (linear on
# normal prose, inheriting upstream SB8's quadratic scan on pathological long
# space/close runs after "." / ATerm). max_chars < 0 and an unrecognized
# boundary both raise ValueError.
# tors.truncate_suffix_to_bounds(s, n, boundary) is s exactly when s already
# has <= n codepoints.
#
# GIL note: detached_transform's shape: the segmentation scan and cut run with
# the GIL released, then either the original object back (zero marshalling) or
# the O(output) truncated string.
def truncate_suffix_to_bounds(
    text: str,
    max_chars: int,
    boundary: Literal["word", "sentence", "grapheme"] = "word",
) -> str: ...

# The DB-column truncation shape: hard cut to at most max_chars codepoints
# plus a U+2026 ellipsis marker, never mid-grapheme-cluster (combining
# accents, ZWJ sequences, flag pairs snap back past the whole cluster). No
# word/sentence awareness (unlike truncate_to_bounds): a storage bound is
# positional, not semantic. At most max_chars - 1 codepoints are kept plus
# the one-codepoint marker, so the result never exceeds max_chars (it falls
# short when cluster backoff requires it); no trailing-whitespace trim.
# tors.truncate_ellipsis(s, n) is s exactly when s already has <= n
# codepoints. max_chars == 0 yields "" (no room for even the marker);
# max_chars < 0 raises ValueError.
#
# GIL note: detached_transform's shape, the same as truncate_to_bounds.
def truncate_ellipsis(text: str, max_chars: int) -> str: ...

# Is claim grounded in source: fuzzy=False (default) is source.contains(claim)
# exactly; fuzzy=True is a windowed difflib-ratio scan of source against
# threshold (a lexical check: no NLI/semantic model; see the crate's
# grounded_impl module docs for exactly what the score measures and its
# DoS-bounded windowing over long sources). fuzzy=True is a superset of
# fuzzy=False: a verbatim substring is grounded before windowing and before
# deadline_ms applies (so threshold=1.0 fuzzy subsumes exact containment, and
# a verbatim claim never times out). Every windowed score uses the
# claim-length denominator 2*L -- a truncated tail window's missing chars
# are mismatches, never a discounted denominator, so the verdict never
# depends on where the evidence sits relative to the source's end; a source
# shorter than the claim is the one exception, scored as one
# direct whole-source difflib 2*M/(m+n) ratio. Near matches are
# alignment-independent
# in the guarantee band: a region with aligned ratio r is detected at any
# offset whenever r >= max(0.75, threshold + 1/32) (a bounded refinement
# pass over the best coarse windows; one typo in a 9+ char claim clears the
# 0.85 default wherever it sits), best-effort below r = 0.75, and evictable
# from the 64 refinement candidates by adversarial decoys (the regime
# deadline_ms exists for). An empty claim is vacuously
# grounded in anything on both paths. threshold must be in [0.0, 1.0].
# deadline_ms is only accepted (and only meaningful) when fuzzy=True; it
# bounds the whole fuzzy scan the same way diff_opcodes' deadline_ms does:
# TimeoutError on expiry, a positive-finite-or-None precondition validated
# before any work runs.
#
# GIL note: fuzzy=False is one detached str.contains call; fuzzy=True runs
# the whole windowed scan with the GIL released, the TimeoutError (if any)
# constructed after the GIL is reacquired: the diff_opcodes shape.
def is_grounded(
    claim: str,
    source: str,
    *,
    fuzzy: bool = False,
    threshold: float = 0.85,
    deadline_ms: float | None = None,
) -> bool: ...

# The recall twin of is_grounded (the precision side): what fraction of the
# SOURCE's tokens does `text` actually utilize, the model-free
# operationalization of TRACe's uTilization metric (Friel, Belyi & Sanyal
# 2024, RAGBench §3.2: utilization = the length of the utilized context
# spans over the context's length). Measured as ROUGE-W recall (Lin 2004's
# Equation 15 R factor) over the grounding family's own UAX #29
# tokenization (case-fold + NFC; the CJK blocks per character, see
# docs/api.md: halfwidth forms and jamo streams stay one token): one
# tokenization and
# one shaping shared with `highlight`/`ground_sentences`, so the precision
# and recall surfaces never disagree about what a token is; a text quoting
# a CONTIGUOUS passage of the source outscores one scattering the same
# tokens through filler (the weighted-LCS shaping). Qualification: the WLCS
# fill is a ROUGE-W-shaped monotone max-on-match recurrence (Lin 2004,
# Eq. 15, with the forced-diagonal branch replaced by max to preserve
# candidate monotonicity), a greedy-run-weighted alignment score, not the
# literal weighted-LCS optimum. NOT bit-compatible with the official ROUGE
# package or rouge-score; the deviation is deliberate (monotonicity) and
# verified in tests. A lexical overlap
# signal, not a semantic one: it measures token coverage, not whether the
# information was genuinely used. Identical text and source are 1.0 (up to
# f64 rounding of the DP's accumulation, within 1e-9); disjoint, token-free,
# or empty operands are exactly 0.0 (TRACe's ratio is 0/0 there; 0.0 is the
# conservative reading). Cost: the classic
# weighted-LCS DP, O(|S|*|T|) time with O(max(|S|, |T|)) DP scratch memory
# (four reused row buffers plus a min-sized shaping table, never an n*m
# matrix); at most the first 16384 tokens of each operand are
# scanned, the denominator being the source tokens actually scanned.
#
# GIL note: the two argument borrows under the GIL, the whole
# tokenize/intern/score pass under one py.detach; the residue is a single
# float.
def grounding_coverage(source: str, text: str) -> float: ...

# Snippet-provenance grounding: WHERE the query's evidence sits in a chunk.
# A ROUGE-W-shaped weighted-LCS F1 (recall-oriented length-weighted LCS,
# Lin 2004) over UAX #29-tokenized anchor runs, expanded to sentence bounds
# when a single sentence encloses the whole run and fits the budget,
# returned as non-overlapping snippets in position order with CHARACTER
# offsets into the original `text` (`text[start:end]` is exactly
# the snippet's `text`, round-tripping through CJK/accents/emoji), plus the
# best snippet's score. Qualification: the WLCS fill is a ROUGE-W-shaped
# monotone max-on-match recurrence (Lin 2004, Eq. 15, with the
# forced-diagonal branch replaced by max to preserve candidate
# monotonicity), a greedy-run-weighted alignment score, not the literal
# weighted-LCS optimum. NOT bit-compatible with the official ROUGE package
# or rouge-score; the deviation is deliberate (monotonicity) and verified
# in tests. Empty/token-free query or text, and
# `max_snippets=0`, return the empty result (never an error); `max_chars`
# bounds every snippet's length (a snippet always holds at least one token,
# even when the budget is smaller than that token; 0 is a ValueError).
# Pathological chunks are bounded: at most the first 16384
# text tokens and 128 query terms are scanned.
#
# GIL note: the argument borrows under the GIL, the whole tokenize/score/
# select pass under one py.detach (the is_grounded shape): the GIL-held
# residue is only the O(snippets) dict marshalling, built through the shared
# chunked marshalling (GIL-yielding every ~7ms on large lists).
def highlight(
    query: str,
    text: str,
    *,
    max_snippets: int = 3,
    max_chars: int = 400,
) -> GroundingResult: ...

# Sentence-level grounding batch: EVERY UAX #29 sentence of `text`, scored
# against `query` with the same ROUGE-W F1 the snippet surface ranks spans
# with (the same qualified monotone max-on-match variant, see `highlight`'s
# note; not bit-compatible with the official ROUGE package), in position
# order, the bridge primitive a downstream NLI verifier
# (MiniCheck/SummaC style) consumes. Note the argument order:
# `ground_sentences(text, query)`, the OPPOSITE of `highlight(query,
# text)`. The citation unit is the sentence (the
# ALCE baselines' unit: Gao et al. 2023); the score is a RANKING signal, not
# an answerability verdict (Joren et al. 2024, "Sufficient Context": a
# lexical overlap cannot judge sufficiency, run a model over the
# top-scored sentences for that). The aggregate `score` is the best
# sentence's F1 (the MAX, not the mean: the retrieval signal the bridge
# needs, `highlight`'s own aggregate shape, and stable under irrelevant
# additions: one evidence sentence in a long document must not read as
# ungrounded because the document is long). An empty/token-free query
# scores every sentence 0.0 (the segmentation is the answer's shape; the
# query only drives scores); an empty text returns the empty result,
# degenerate input is a valid answer, never an error. `max_chars` bounds
# each sentence's SCORED window (a longer sentence is scored over its
# leading token-boundary window, at least one token; its reported span
# still covers the whole sentence, the exact window boundary is an
# implementation detail, deliberately not exposed); `None` scores whole
# sentences, and `max_chars` accepts `__index__` int-likes while rejecting
# `bool` with TypeError and raising ValueError for <= 0 or out-of-range
# values. Pathological chunks are bounded: at most the first 16384
# text tokens and 128 query terms are scanned (sentences past the cap score
# 0.0, their offsets and text still exact).
#
# GIL note: the argument borrows under the GIL, the whole segment/tokenize/
# score pass (linear in the text at a bounded query width) under one
# py.detach (the highlight shape): the GIL-held residue is only the
# O(sentences) dict marshalling, built through the shared chunked
# marshalling (GIL-yielding every ~7ms on large reports).
def ground_sentences(
    text: str,
    query: str,
    *,
    max_chars: int | None = None,
) -> SentenceGrounding: ...

# The grounding-report composition: the Deepchecks "Grounded in Context"
# pipeline shape (Gerner et al. 2025, arXiv 2504.15771: decompose the
# output into statements, score each statement against the context,
# aggregate into one verdict) with tors's lexical layer in place of the
# paper's NLI entailment model. Decomposition is the suite's UAX #29
# sentence segmentation (sentence_bounds' exact tuples); per-sentence
# scoring is the best sentence-source alignment highlight itself scores
# (the sentence as the query, 1 snippet, the default 400-char budget),
# best_source the argmax source index (None when nothing aligns);
# `grounded` is threshold-parameterized (is_grounded's documented 0.85
# default) and no source list grounds nothing even at threshold 0.0.
# The aggregate's `coverage` is grounding_coverage's text-level recall
# reading and `query_score` the optional query's ground_sentences
# aggregate (0.0 when query is None). The LEXICAL layer, named as such:
# the paper's NLI entailment step is the handoff a consumer's own model
# takes over from.
#
# GIL note: ONE detached pass for the WHOLE report (the composition runs
# server-side, never one detach per sentence: the underlying primitives
# already detach their own passes when called directly); the residue is
# only the O(sentences) dict marshalling, built through the shared chunked
# marshalling (GIL-yielding every ~7ms on large reports).
def grounding_report(
    text: str,
    sources: list[str],
    query: str | None = None,
    *,
    threshold: float = 0.85,
) -> GroundingReport: ...

# GIL note: urllib.parse.quote/unquote are pure Python: a GIL-held
# whole-text pass for the most-used encoding operation in web/ingestion
# pipelines. These are byte-exact stdlib parity (pinned differentially per
# CI leg), one detached native pass, with the identity lane
# f(s) is s when nothing encodes/decodes. The stdlib's encoding/errors
# parameters are out of scope (UTF-8 only).
def quote(text: str, safe: str = "/") -> str: ...
def quote_plus(text: str, safe: str = "") -> str: ...
def unquote(text: str) -> str: ...
def unquote_plus(text: str) -> str: ...

# GIL note: difflib's ratio/get_close_matches shape over the same Myers
# engine as diff_opcodes: two str-in borrows, the search GIL-released, a
# single float out. get_close_matches returns the original candidate
# objects (references, zero marshalling). Validity-first parity (difflib's
# M is anchoring-dependent): exact agreement on the forced-alignment
# classes, the divergence rows pinned. deadline_ms bounds the whole call
# (TimeoutError on expiry; an enormous-but-finite budget saturates to
# unbounded).
def similarity_ratio(a: str, b: str, *, deadline_ms: float | None = None) -> float: ...
def get_close_matches(
    word: str,
    possibilities: Iterable[str],
    n: int = 3,
    cutoff: float = 0.6,
    *,
    deadline_ms: float | None = None,
) -> list[str]: ...

# GIL note: the edit-distance/similarity metrics CPython has no stdlib
# spelling of: O(n*m) DP passes GIL-released with a per-row/phase
# deadline_ms check (TimeoutError on expiry; the budget is the DoS guard:
# two 1 MiB strings are minutes of DP). Character-level; pinned to strsim
# 0.11 crate-side as the differential oracle; symmetric; single int/float
# returns, no marshalling class.
def levenshtein(a: str, b: str, *, deadline_ms: float | None = None) -> int: ...
def jaro(a: str, b: str, *, deadline_ms: float | None = None) -> float: ...
def jaro_winkler(a: str, b: str, *, deadline_ms: float | None = None) -> float: ...

# GIL note: two sequence borrows under the GIL, the whole alignment (a
# leftmost exact-match scan plus a semi-global Sellers DP over an
# O(len(query)) rolling column pair) under one detach, then the O(operations)
# dict marshalling. Semi-global: the whole query must be aligned, but the
# matching haystack span may start and end anywhere, so this answers
# "where in this document does this phrase appear" without a known offset.
# Token substitution is a thresholded normalized character Levenshtein
# (token_threshold = 0.8 is the default: one edit in a five-character word is
# accepted, "2024" vs "2025" and unrelated boundary tokens are not), and
# costs are exact fixed point, so a score sitting exactly on min_score is
# accepted. The optimum is selected by (cost, span length, start), so the
# answer is deterministic: the shortest span at the lowest cost, leftmost
# first. Empty input, or a span with no positive evidence, returns None;
# include_ops asks for the operation list. A full-DP span that would exceed
# the traceback cell cap raises ValueError with
# .kind == "traceback_limit_exceeded" (retry with include_ops=False); an exact
# occurrence emits its match operations directly without a matrix.
# deadline_ms bounds the whole call (TimeoutError on expiry).
def fuzzy_align_tokens(
    query: Sequence[str],
    haystack: Sequence[str],
    *,
    token_threshold: float = 0.8,
    min_score: float = 0.0,
    include_ops: bool = False,
    deadline_ms: float | None = None,
) -> TokenAlignment | None: ...

# GIL note: replace_many's classes exactly (one GIL-held dict walk, the
# scan+splice GIL-released, one string out), with the length guarantee: for
# each matched span of L characters, its replacement value is truncated to
# its first L characters if the value has >= L characters, or emitted in
# full and padded with copies of `mask` out to L characters if it has fewer
# (mask is never consulted on the truncation branch), so the output's
# character count and every non-matching span's offsets equal the input's
# (redaction that keeps pre-computed offsets valid). Pass "" as a value to
# force pure masking. mask must be exactly one character (one codepoint;
# ValueError otherwise). Lone surrogates in `text` neutralize 1:1 to U+FFFD
# (keys, values, and `mask` stay strict UTF-8). Identity contract: is s
# exactly when s is surrogate-free and == s.
def replace_many_masked(text: str, replacements: dict[str, str], mask: str = "*") -> str: ...

# The object content hash: lowercase-hex SHA-256 of the canonical form the
# `spec=` argument selects.
#
# `spec="python"` (the default, unchanged from every earlier version) is
# EXACTLY json.dumps(obj, sort_keys=True, separators=(",", ":")) with
# default ensure_ascii and allow_nan -- byte-identical with the stdlib
# expression, pinned differentially against it. Leaves: str, int
# (arbitrary precision), float (Python's own repr spelling; NaN/Infinity/
# -Infinity literals), bool, None; containers: list, tuple (serializes as
# a list), dict (keys sorted BEFORE stringification; str/int/float/bool/
# None keys coerced to their json string form). Anything else raises
# TypeError naming the type (note: the static `JSONValue` alias uses
# covariant structural `Sequence` and mapping protocols for ergonomics, so
# it is statically wider than the runtime `list`/`tuple`/`dict` check);
# circular references raise ValueError; a str holding lone surrogates
# raises UnicodeEncodeError where json.dumps accepts it (the crate-wide
# str-borrow divergence, documented in docs/api.md). Deterministic: any dict
# key order yields the same hash, except a dict holding two distinct NaN
# keys — their output order is timsort's over an inconsistent comparator,
# insertion-order-dependent, matching the json oracle (see docs/api.md).
#
# `spec="jcs"` hashes the RFC 8785 (JSON Canonicalization Scheme) form
# instead: raw UTF-8 strings with only the JSON-forced escapes, ECMA-262
# number spellings, object keys ordered by UTF-16 code unit, and integers
# only inside the I-JSON safe range `-(2**53 - 1)..=2**53 - 1`. It is
# byte-identical with
# hashlib.sha256(canonical_json_jcs(obj).encode("utf-8")).hexdigest()
# and raises the same refusals canonical_json_jcs does (ValueError for
# NaN/infinity, unsafe integers, and duplicate key names; TypeError for
# non-str dict keys and unsupported value types; UnicodeEncodeError for lone
# surrogates).
#
# `spec` is validated before `obj` is walked: an unknown name raises
# ValueError naming the closed set, a non-str/None spec or a positional spec
# raises TypeError.
#
# GIL note: the object walk and leaf spellings run under the GIL (the
# standard arg-walk class, O(tree): under the Python spec one borrow+copy
# per str, one storage read per int, one repr call per float; under the JCS
# spec one borrow+copy per str and per object key, one storage read per int
# or float), and the canonical-form emission plus the SHA-256 run under one
# py.detach.
#
# Bounds (generic ValueError, no bound values leaked): subclass hooks run to
# completion under the GIL and abort past the per-container bound. Under
# spec="python", dict subclasses whose keys are all exact str/int/bool sort
# on the native fast paths (no interpreter sort, nothing against these
# bounds), while exotic-key subclass dicts (any
# float/big-int/mixed/NaN/subclass key) delegate to CPython's own list.sort
# and abort past 100k keys in one dict or 500k delegated pairs per call. Both
# specs abort exact+protocol nesting past the untrusted-input ceiling
# (100k exact levels hash, 200k raises RecursionError). Protocol nesting past
# ~1000 (sys.getrecursionlimit()) raises RecursionError even where stdlib
# 3.12+ succeeds (documented conservative divergence). Treat content_hash as
# trusted-input-only for subclass hooks, for depth beyond ~10-20k frames,
# and for breadth beyond ~200-500k visited objects.
def content_hash(
    obj: JSONValue,
    *,
    spec: ContentHashSpec = "python",
) -> str: ...

# The RFC 8785 (JSON Canonicalization Scheme) canonical JSON text of obj, as
# UTF-8 str: the byte string a signing or content-addressing peer must
# reproduce exactly. Strings are raw UTF-8 with only the JSON-forced escapes
# (no ensure_ascii, no normalization; `/` and U+007F verbatim, valid
# Unicode noncharacters verbatim for cross-language interop), numbers use
# the ECMA-262 spelling of a finite double (-0.0 is "0", 1e20 is
# "100000000000000000000", 1e-7 is "1e-7"), integers must be I-JSON safe
# integers in -(2**53 - 1)..=2**53 - 1, and object keys sort by UTF-16 code
# unit (U+1F600 before U+E000), with compact separators and no whitespace.
#
# Accepted leaves: str, int, float, bool, None; containers: list, tuple
# (both serialize as [...]), dict, and their subclasses (a dict subclass is
# read through its overridable .items(), a list/tuple subclass through its
# __iter__). Anything else raises TypeError naming the type; NaN, infinity,
# unsafe integers, duplicate key names, and circular references raise
# ValueError; a lone surrogate (value or key) raises UnicodeEncodeError; a
# non-str dict key raises TypeError.
#
# GIL note: the object walk runs under the GIL (the standard arg-walk
# class, O(tree)); canonical-form emission, including number spelling, and
# the owned tree's teardown run under one py.detach. It shares content_hash's
# subclass-hook, nesting, and visited-object bounds; key sorting and
# duplicate detection run during the detached emission.
def canonical_json_jcs(obj: JSONValue) -> str: ...

# Domain-separated SHA-256 (RFC 6962-style: leaves hash 0x00‖chunk, internal
# nodes hash 0x01‖left‖right): not the crate's undifferentiated default,
# which is forgeable (CVE-2012-2459-class leaf/internal-node confusion).
# An EMPTY chunk list refuses (`ValueError` "root of no chunks"): the
# RFC 6962 empty-tree hash exists but is a statement about an ABSENT
# structure — a caller hashing nothing almost certainly means an upstream
# bug, so the error is the contract (the empty case is pinned in the
# battery).
def merkle_root(chunks: list[bytes]) -> str: ...
def merkle_diff(chunks_a: list[bytes], chunks_b: list[bytes]) -> list[int]: ...

# One-shot hashing, the request-signing/content-check primitives. Each
# algorithm computes its digest once and offers two output spellings:
# lowercase hex (the _hex names) and the raw digest bytes (the _digest
# names — the call sites that base64-encode a signature, chain a digest
# back in as a key, or slice a stable int off it). The whole digest (hex
# formatting included, on the hex spellings) runs under one
# py.detach. str input is its UTF-8 bytes (tors.sha256_hex(s) ==
# hashlib.sha256(s.encode("utf-8")).hexdigest(); hashlib itself refuses
# str — the convenience is deliberate). bytes input is exactly bytes
# (bytearray/memoryview raise TypeError, the bytes-in family's
# immutable-buffer doctrine — wrap first, bytes(buf), then hash); a lone
# surrogate raises UnicodeEncodeError
# at the argument boundary (the crate-wide str-in contract). Stateless
# one-shot only: no hash object, no streaming surface (tors is stateless
# by charter; for incremental feeding, hashlib's object API is the right
# tool and is not duplicated).
#
# SECURITY: md5 and sha1 — either spelling, _hex or _digest — are
# checksum/legacy-interop only (Content-MD5, S3 ETags, cache-busting,
# quick compares) — broken for security since the 2000s (md5 collisions
# since 2004, sha1's first practical collision 2017). Never use either
# for signatures, certificates, or passwords; the sha256/sha512/hmac
# names are the security side.
def md5_hex(data: str | bytes) -> str: ...
def sha1_hex(data: str | bytes) -> str: ...
def sha256_hex(data: str | bytes) -> str: ...
def sha512_hex(data: str | bytes) -> str: ...
def md5_digest(data: str | bytes) -> bytes: ...
def sha1_digest(data: str | bytes) -> bytes: ...
def sha256_digest(data: str | bytes) -> bytes: ...
def sha512_digest(data: str | bytes) -> bytes: ...

# HMAC-SHA-256, the request-signing primitive (webhook signatures, AWS
# SigV4-style HMAC chains, API auth): byte-identical to
# hmac.new(key, data, hashlib.sha256).hexdigest(), in the same two
# output spellings (hmac_sha256_digest returns the raw 32 bytes — the
# shape the base64-encoding webhook schemes want). Each argument carries
# the hashing family's str|bytes contract independently (a str key is
# its UTF-8 bytes, the spelling a webhook secret arrives in); any key
# length is legal, empty included (parity with stdlib hmac). The key is
# held in memory for the call and is not zeroized on return — the same
# posture as the stdlib hmac/hashlib spelling. A non-ASCII str argument
# pays the one-time O(input) UTF-8 materialization independently per
# argument; the measured HMAC wall cells use bytes key+data, equivalently
# the ASCII zero-copy lane. GIL model:
# both borrows under the GIL, the whole keyed digest (key derivation
# included) plus hex formatting under one detach.
def hmac_sha256_hex(key: str | bytes, data: str | bytes) -> str: ...
def hmac_sha256_digest(key: str | bytes, data: str | bytes) -> bytes: ...


# The UUIDv7 helper trio (RFC 9562 layout): the keyset-pagination /
# time-bucketed-query primitives over time-ordered IDs. uuid7_timestamp_ms
# returns the 48-bit big-endian unix-millisecond field (the leading six
# bytes; datetime.fromtimestamp(ms / 1000, UTC) is the ID's creation
# instant), ValueError naming the found version when the version nibble is
# not 7. uuid_version returns the version nibble (byte 6's high half,
# 0-15) for any UUID of any variant: the field itself, no variant check
# (the variant is byte 8's top two bits, a different field, out of scope).
# uuid_parse is canonical text -> the 16 raw bytes, strict: exactly 36
# characters, hyphens at 8/13/18/23, lowercase hex elsewhere, ValueError
# naming the problem and the accepted form otherwise (positions 0-based).
# The stdlib uuid.UUID also accepts braces, urn:uuid:, hyphen-less hex,
# and uppercase; tors deliberately does not (the validation-primitive
# contract, the same closed-set strictness as errors=/boundary=), pinned
# as deliberate divergences in tests/test_uuid.py.
#
# GIL note: the bytes spelling borrows the argument zero-copy and the bit
# extraction runs under py.detach; the str spelling validates and
# transcodes under the GIL (36 bytes, smaller than the call's own
# marshalling residue -- a detached parse would be overhead for its own
# sake) with the extraction detached after it, so the int-out pair keeps
# the crate's GIL-free-core contract uniform. uuid_parse is the trio's
# zero-detach member: its whole work is that 36-byte parse (no int-out
# tail exists to detach) and it runs GIL-held by design, ~70ns a call
# (re-measured after the uuid-crate adoption). Exactly
# bytes or str for the int-out pair (bytearray/memoryview: TypeError, the
# bytes-in surface's exactly-bytes contract); exactly str for uuid_parse.
def uuid7_timestamp_ms(value: bytes | str) -> int: ...
def uuid_version(value: bytes | str) -> int: ...
def uuid_parse(value: str) -> bytes: ...


# FastCDC 2020 content-defined chunking: (start, end) byte spans (not
# codepoints: a byte-level primitive, unlike word_bounds/sentence_bounds),
# partitioning data exactly. Empty input -> []; input shorter than min_size
# -> one chunk covering the whole input. Deterministic; a small edit only
# perturbs the chunks nearest it, not every boundary after it (the natural
# upstream of merkle_root/merkle_diff's list[bytes] for byte-level dedup).
# min_size/avg_size/max_size must satisfy fastcdc's own bounds (each even;
# min_size <= avg_size <= max_size) or ValueError is raised before any
# chunking runs. Defaults are the crate's own documented example values.
def chunk_cdc(
    data: bytes, *, min_size: int = 4096, avg_size: int = 16384, max_size: int = 65534
) -> list[tuple[int, int]]: ...

# GIL note: the context-window/RAG packing primitive: boundary-aware cuts
# under a character budget (truncate_to_bounds' own cut rule applied
# repeatedly; the whole-text bounds computed once, GIL-released). Offsets
# are Python str indices. overlap=0 (default): the original lossless-
# partition contract, unchanged; chunks are non-empty, contiguous,
# covering, each <= max_chars codepoints, joining them reproduces the
# input exactly; a grapheme-safe hard cut applies when a single
# word/sentence exceeds the budget. Every cut is grapheme-cluster-safe, so
# max_chars can be exceeded only in the pathological case of a single
# cluster (e.g. an oversized ZWJ emoji chain) wider than the remaining
# budget. overlap > 0: each chunk after the first starts `overlap`
# codepoints before the previous chunk's end, snapped to the nearest
# boundary (never mid-word/mid-sentence): the RAG-retrieval shape, at
# the cost of the lossless-join guarantee. overlap must be < max_chars
# (ValueError otherwise); a chunk shorter than the requested overlap
# silently degrades to zero overlap for that one transition rather than
# stall, and so does an overlap whose re-cut would land the next chunk
# strictly inside its predecessor (the same text twice): the transition
# falls back to the zero-overlap cut, so chunk ends always strictly
# advance. The return marshalling is O(chunks) 2-tuples of ints (the
# plain-Vec list-return marshalling class).
def chunk_text(
    text: str,
    max_chars: int,
    *,
    overlap: int = 0,
    boundary: Literal["word", "sentence"] = "word",
) -> list[tuple[int, int]]: ...

# The streaming twin of chunk_text: same sequence, same argument contract,
# the word_bounds_iter shape (whole scan under one detach at construction,
# one 2-tuple per __next__): avoids materializing a list for documents
# that chunk into the hundreds of thousands of pieces. Error precedence
# matches the list spelling exactly: a lone-surrogate str raises
# UnicodeEncodeError (the text conversion) before any other argument's
# conversion or validation error, list and iter alike.
def chunk_text_iter(
    text: str,
    max_chars: int,
    *,
    overlap: int = 0,
    boundary: Literal["word", "sentence"] = "word",
) -> Iterator[tuple[int, int]]: ...

# GIL note: word-count-windowed chunking: the semantic-chunking RAG
# shape, measured in real word tokens (word_bounds' segments filtered to
# non-whitespace-only ones: word_bounds itself gives an inter-word space
# run its own segment, so grouping raw segments would silently mean
# "words_per_chunk roughly halved" on ordinary prose) rather than a
# character budget. Each chunk spans `words_per_chunk` consecutive word
# tokens, its span the first token's start through the last's end (not
# through trailing whitespace after it, so unlike chunk_text this is not
# a covering partition: chunks are not necessarily contiguous); `overlap`
# words repeat at the start of the next chunk. The final chunk may hold
# fewer than words_per_chunk tokens when the total doesn't divide evenly.
# Empty text, or text with no word tokens at all, -> []. overlap must be
# < words_per_chunk (ValueError otherwise): the stride
# words_per_chunk - overlap is always >= 1 once validated, so forward
# progress needs no runtime fallback the way chunk_text's
# character-granularity overlap does. GIL-released whole pass; O(chunks)
# 2-tuple marshalling.
def chunk_by_words(
    text: str, words_per_chunk: int, *, overlap: int = 0
) -> list[tuple[int, int]]: ...

# The streaming twin of chunk_by_words: same shape as chunk_text_iter.
# Error precedence matches the list spelling exactly: a lone-surrogate str
# raises UnicodeEncodeError (the text conversion) before any other
# argument's conversion or validation error, list and iter alike.
def chunk_by_words_iter(
    text: str, words_per_chunk: int, *, overlap: int = 0
) -> Iterator[tuple[int, int]]: ...

# chunk_by_words' sentence-count twin (sentence_bounds' UAX #29
# segmenter). Same contract, same argument validation, same empty-input
# answer.
def chunk_by_sentences(
    text: str, sentences_per_chunk: int, *, overlap: int = 0
) -> list[tuple[int, int]]: ...

# The streaming twin of chunk_by_sentences: same shape as chunk_text_iter.
# Error precedence matches the list spelling exactly: a lone-surrogate str
# raises UnicodeEncodeError (the text conversion) before any other
# argument's conversion or validation error, list and iter alike.
def chunk_by_sentences_iter(
    text: str, sentences_per_chunk: int, *, overlap: int = 0
) -> Iterator[tuple[int, int]]: ...

# chunk_by_words/chunk_by_sentences' paragraph-count twin. A paragraph
# boundary is a run of 2+ consecutive newline characters (\r\n counts as
# one unit, matching normalize's own CR/CRLF folding): the "2+ newlines
# survive as the paragraph gap" convention normalize's own pipeline
# already uses (it collapses 3+ down to exactly 2, never below). This is
# a heuristic, not a Unicode Standard segmentation (there is no UAX for
# paragraphs): a single \n is ordinary content, not a break. Unlike the
# word/line twins, paragraphs have no content filter: a whitespace-only
# paragraph is emitted as a chunk (only fully-empty spans are dropped),
# so an overlapping pair of chunks can share blank content. Same
# contract, same argument validation, same empty-input answer as its
# siblings.
def chunk_by_paragraphs(
    text: str, paragraphs_per_chunk: int, *, overlap: int = 0
) -> list[tuple[int, int]]: ...

# The streaming twin of chunk_by_paragraphs: same shape as chunk_text_iter,
# and the same rationale as every other _iter spelling: the list retains every
# Python tuple at once (word_bounds on 12 MiB of prose produces 3.67M spans;
# its shared chunked marshalling yields the GIL during construction but does
# not reduce that peak memory), and a paragraph-heavy corpus (a
# multi-MiB article dump or report batch) is in that piece-count class,
# chunking into hundreds of thousands of pieces. Error precedence matches
# the list spelling exactly: a lone-surrogate str raises UnicodeEncodeError
# (the text conversion) before any other argument's conversion or
# validation error, list and iter alike.
def chunk_by_paragraphs_iter(
    text: str, paragraphs_per_chunk: int, *, overlap: int = 0
) -> Iterator[tuple[int, int]]: ...

# chunk_by_words/chunk_by_sentences/chunk_by_paragraphs' line-count twin.
# A line break is a \n, a lone \r, or a \r\n pair counted as one unit
# (the same CR/CRLF folding convention; str.splitlines' exotic separators
# \v, \f, NEL, LS, PS are not breaks here). A line counts as a line
# only when it carries at least one non-whitespace codepoint, the same
# real-token discipline chunk_by_words applies to word segments: blank
# lines neither count toward lines_per_chunk nor split a chunk's interior
# (they ride along inside a chunk's span exactly as inter-word whitespace
# rides along in chunk_by_words), so lines_per_chunk=200 means 200
# content lines. "Non-whitespace" is definitional: the Unicode
# White_Space property (char::is_whitespace), under which an NBSP-only
# line is blank and U+001C-U+001F (FS/GS/RS/US) count as line content,
# diverging from Python's str.isspace() (which treats those four as
# whitespace) and from str.splitlines (which even breaks on them; tors
# does not). Spans run first included line's start through last
# included line's end, not through the trailing break (not a covering
# partition); a trailing break at end of text yields no trailing empty
# line. Final chunk may hold fewer lines; empty or no-content-line text
# -> []. overlap repeats whole lines at the next chunk's start and must
# be < lines_per_chunk (ValueError otherwise; the stride
# lines_per_chunk - overlap is always >= 1 once validated). GIL-released
# whole pass; O(chunks) 2-tuple marshalling.
def chunk_by_lines(
    text: str, lines_per_chunk: int, *, overlap: int = 0
) -> list[tuple[int, int]]: ...

# The streaming twin of chunk_by_lines: same shape as chunk_text_iter,
# and the same rationale as every other _iter spelling: the list retains every
# Python tuple at once (word_bounds on 12 MiB of prose produces 3.67M spans;
# its shared chunked marshalling yields the GIL during construction but does
# not reduce that peak memory), and a line-oriented corpus (a
# multi-MiB log or transcript) is in that piece-count class, chunking into
# hundreds of thousands of pieces. Error precedence matches the
# list spelling exactly: a lone-surrogate str raises UnicodeEncodeError
# (the text conversion) before any other argument's conversion or
# validation error, list and iter alike.
def chunk_by_lines_iter(
    text: str, lines_per_chunk: int, *, overlap: int = 0
) -> Iterator[tuple[int, int]]: ...

# Priority-ordered fallback chunking (LangChain's RecursiveCharacterTextSplitter
# pattern): cut at the coarsest level that fits max_chars, falling back to
# finer levels only when a coarser one has no in-budget cut. separators=None
# uses tors's own accurate hierarchy (heading -> paragraph -> sentence ->
# word -> a grapheme-safe raw cut, always the final unconditional fallback).
# The heading level bounds chunks at ATX markdown heading lines: a
# section's content never merges across a heading of higher rank, each cut
# lands before the heading (the heading rides with the section that follows
# it, the pre-heading newline run dropped), and a whole-document budget over
# a heading-bearing document comes back as its sections, not one giant chunk.
# The level is ATX-only (verified against the documents engines' emitters,
# which all emit ATX: setext underlines are excluded), tracks fenced code
# blocks (a '# comment' inside a fence is code, not a heading), and is
# gated: text with no '#' byte never realizes it, so heading-free input
# chunks identically to paragraph -> sentence -> word. Precedence: budget > heading
# > paragraph > sentence > word (a section wider than max_chars still
# splits at finer levels).
# separators=[...] is a caller-supplied sequence of literal strings (not
# regex), any Sequence (list or tuple) of literals and None entries; str,
# dict, set, and generators raise TypeError at extraction, coarsest first,
# e.g. ["\n## ", "\n\n", ". ", " "] for markdown-header-aware
# chunking: replaces the default hierarchy, but the raw cut is still always
# appended. A None entry in an otherwise-literal sequence splices the default
# hierarchy's accurate levels in at that position: ["\n", None] is
# line -> heading -> paragraph -> sentence -> word -> raw cut, the
# line-oriented-text shape (a chat thread, one message per line, never split
# mid-line) whose oversized-line fallback is the real UAX #29 segmenter
# rather than the ". "/" " literal guesses an all-literal list pins it to;
# [None] is identical to separators=None. The reserved literal "heading" is
# the heading level itself (the explicit opt-in for custom hierarchies), not
# a split on the word. Not a lossless partition (unlike
# chunk_text): the separator itself is dropped between chunks, the same
# chunk_by_paragraphs convention. That includes the final
# window: a window that opens on a separator match is skipped even at the
# final-chunk exit, so a trailing separator run survives only as a suffix
# of a content-bearing chunk and an all-separator document chunks to zero
# chunks. overlap snaps to the nearest grapheme boundary (not necessarily
# a semantic one, a documented simplification of chunk_text_overlapping's
# single-level snap); overlap_boundary="word" additionally snaps that
# candidate back to the nearest UAX #29 word boundary (the word-bounds
# level, realized lazily and shared with the windows; falls back to the
# grapheme candidate when the word level has no boundary in the
# snap-back range, and is a no-op at overlap=0); the decline-the-snap
# lookahead runs after the word snap, unchanged. Unknown overlap_boundary
# values raise ValueError. max_chars < 1 or overlap < 0
# raise ValueError; overlap >= max_chars raises ValueError. Empty text
# returns []; an empty separators sequence is legal and skips straight to the
# raw-cut fallback.
def chunk_hierarchical(
    text: str,
    max_chars: int,
    separators: Sequence[str | None] | None = None,
    *,
    overlap: int = 0,
    overlap_boundary: Literal["grapheme", "word"] = "grapheme",
) -> list[tuple[int, int]]: ...

# Section-aware Markdown chunking into offset-only `MarkdownChunk` dicts of at
# most `max_chars` Unicode codepoints (with `overlap` codepoints of
# word-aligned trailing context). `start`/`end` are Python str index (codepoint)
# offsets with `text[start:end]` the verbatim chunk, and `section_path` is the
# enclosing ATX heading titles outermost first (() for preamble content).
# Top-level 0 to 3-space fenced code blocks and GFM pipe tables stay atomic (an
# atomic block wider than max_chars is emitted alone, and a single grapheme
# cluster wider than max_chars is kept whole). Blockquotes (`> `) and 4-space
# indents stay prose; list markers cannot open fences, while 0 to 3-space
# continuation fences and 0 to 3-space GFM pipe header+delimiter pairs
# (including `- | a |`) are treated as atomic blocks. Overlap is word-aligned
# and confined to one section, never repeating an atomic block or heading line.
# max_chars < 1, overlap < 0, and overlap >= max_chars raise ValueError before
# the empty-text return; empty or whitespace-only text (Unicode `White_Space`,
# where U+001C-U+001F count as content, matching `chunk_by_lines`) returns [].
#
# GIL note: streaming block scanning and packing run under one py.detach
# directly in codepoint units; the return marshalling is chunked GIL-yielding
# dict construction with interned keys and cached per-title strings and
# per-section path tuples.
def chunk_markdown(
    text: str,
    max_chars: int,
    *,
    overlap: int = 0,
) -> list[MarkdownChunk]: ...

# Token-budget chunking measured by the caller's own token counter (the
# CompiledLemmaDict-style measured exception: a Python callable inside the
# packing). Cuts text at UAX #29 sentence boundaries (a sentence whose own
# measured count exceeds max_tokens is re-cut at word boundaries; a single
# word still wider than the whole budget goes out whole), greedily packs
# consecutive segments into chunks whose measured token count fits
# max_tokens, and returns (start, end) pairs in Python str index
# (codepoint) units: text[start:end] is the chunk. Empty text -> []; text
# that fits whole -> one chunk. token_counter is called with one candidate
# chunk's text per packing decision (O(segments) calls, never one per
# boundary) and must return an int >= 1 for every non-whitespace sentence
# (0 on a non-whitespace sentence, 0 on every sentence of a non-empty text,
# negative, or unreasonably large -> ValueError; non-int -> TypeError; it
# may raise, propagating its exception). Whitespace-only sentence segments
# (such as blank lines between Markdown paragraphs) are allowed to measure
# 0 tokens under word-count tokenizers (`len(text.split())`) and ride along
# inside adjacent chunks without failing; whitespace-only text (where every
# sentence measures 0) still raises ValueError. overlap repeats trailing context into the
# next chunk: an int token count in [0, max_tokens) or a float ratio in
# [0, 1) (floor(ratio * max_tokens) tokens); the shared content is
# counter-relative (a counter that certifies a whitespace run as a token
# can make the overlap a whitespace run); declined for a transition
# that cannot buy new context (degrades to zero overlap rather than stall
# or emit a chunk contained in its predecessor). Chunks are non-empty,
# strictly increasing in start and end, cover to the end, each fits the
# budget per the same counter; overlap=0 is a contiguous lossless
# covering partition.
#
# GIL note: NOT GIL-free, and not documented as one -- the counter is
# Python. The O(text) native half (the codepoint grid, the UAX #29
# sentence segmentation, and each substantial oversized-sentence word
# re-cut) runs under one py.detach; the counter is then invoked
# back-to-back under a steadily held GIL (no per-callback detach churn),
# so a slow counter dominates the call exactly as it would in pure
# Python. Steady holding is what keeps an event loop schedulable:
# CPython's own gil_drop_request handoff fires for bytecode counters,
# and a periodic detached yield at max(2 * sys.getswitchinterval(),
# 2 ms) covers counters that never enter the eval loop (builtins like
# len). A counter that releases the GIL itself (blocking I/O, a native
# extension using Py_BEGIN_ALLOW_THREADS) is schedulable on its own
# released windows. tors.aio.chunk_to_budget adds the thread hop for
# callers who cannot block the loop's own thread.
def chunk_to_budget(
    text: str,
    token_counter: Callable[[str], int],
    *,
    max_tokens: int,
    overlap: int | float = 0,
) -> list[tuple[int, int]]: ...

# chunk_to_budget's GIL-free twin: the same packing over PRE-COMPUTED
# token spans. token_offsets is a sequence of (start, end) pairs in
# Python str index (codepoint) units, one per token, sorted and
# non-overlapping (HuggingFace tokenizers' Encoding.offsets is this
# shape after filtering zero-width spans (HF special tokens emit
# (0, 0)); gaps are allowed -- untokenized text such as inter-token
# whitespace measures 0 tokens). A span's token count is the number of
# token pairs fully contained in it, so the packing is additive and
# exact, with no callback anywhere. Same contract, same validation, same
# return shape as chunk_to_budget for every shared argument (max_tokens,
# overlap, empty text, the budget/coverage invariants); token_offsets
# entries must be (start, end) int pairs with 0 <= start < end <=
# len(text), sorted and non-overlapping (ValueError otherwise).
#
# GIL note: the O(tokens) argument walk runs under the GIL (the standard
# extraction class), then the whole pack (segmentation, budget cuts,
# overlap walk-backs) runs under one py.detach end to end, and the
# return marshalling is the family's usual O(chunks) 2-tuples. The
# GIL-free choice for hot paths.
def chunk_to_offsets(
    text: str,
    token_offsets: Sequence[tuple[int, int]],
    *,
    max_tokens: int,
    overlap: int | float = 0,
) -> list[tuple[int, int]]: ...

# The chunk family's overlap knob, priced: the index-inflation factor
# 1 / (1 - overlap) for an overlap ratio in [0.0, 1.0). The 2026
# systematic chunking study (Bennani & Moslonka 2026, arXiv 2601.14123,
# Finding F1) measured that 10-20% overlap did not improve retrieval
# (|Delta BERTScore| <= 0.004) while chunk count and index size inflate
# by exactly this factor (overlap=0.2 is 1.25x more chunks), hence the
# family's documented overlap=0 default recommendation. Negative values
# and values at or past 1.0 raise ValueError (the factor diverges at the
# asymptote overlap=1: an index built from it is infinite), NaN with
# them. Pure float arithmetic: no detach, no aio twin.
def chunk_overlap_cost(overlap: float) -> float: ...

# The two intrinsic chunk-quality metrics of the LREC 2026
# adaptive-chunking study (de Moura Júnior, Lelong & Blangero 2026,
# arXiv 2603.25333, ekimetrics/adaptive-chunking) over the caller's own
# chunk spans (any
# chunk-family (start, end) tuples, or hand-built spans): `integrity`
# the study's Block Integrity over the suite's own UAX #29 sentence
# spans (a chunk boundary crossing a sentence when it falls strictly
# inside its span farther than `tau` codepoints, default 0, from both
# edges), `cohesion` the study's Intra-Chunk Cohesion as tors's
# dependency-free LEXICAL PROXY (the mean Dice over width-3 word-shingle
# sets of each sentence and its containing chunk; the study's ICC uses
# embedding cosine similarity, a different, weaker-but-usable signal,
# never comparable to the paper's numbers). Both in [0.0, 1.0], both
# keys always present. Degenerate inputs are pinned shapes, never
# errors: an empty chunk list or empty text gives integrity 1.0 (no
# boundary crosses anything, vacuously) and cohesion 0.0 (no
# sentence-chunk pair exists, the conservative 0/0 pin). A span out of
# text's range or with start > end raises ValueError; tau < 0 raises
# ValueError. The chunks walk is capped at 2,000,000 spans (the
# documents-scale bound, sized for the chunk family's own output; past
# it ValueError).
#
# GIL note: the chunks walk and the tau validation under the GIL, the
# whole segment/shingle/score pass under one py.detach; the residue is a
# two-key dict.
def chunk_quality(
    chunks: Sequence[tuple[int, int]],
    text: str,
    *,
    tau: int = 0,
) -> ChunkQuality: ...

# GIL note: the whole tokenize (UAX #29 words) + FNV-1a hash + 64-bit vote
# pass runs GIL-released; a single int return (no marshalling class).
# Deterministic across processes, machines, and platforms within one tors
# build (FNV-1a, not the per-process-seeded DefaultHasher); the tokenizer
# reads the crate's UAX #29 segmentation tables plus std's White_Space
# table, whose Unicode version is the rustc's, so re-baseline a persisted
# fingerprint on every tors upgrade or rebuild. Near-duplicate detection:
# Hamming distance (a ^ b).bit_count(). Measured anchors: single-word
# edits at document scale move it <= 4 bits, at sentence scale <= 14;
# unrelated sentences sit >= 23 bits apart. Thresholds are
# corpus-dependent: calibrate per deployment. Order-invariant (a
# bag-of-words vote).
def simhash64(text: str) -> int: ...

# GIL note: simhash64's classes exactly: the whole tokenize+hash+vote
# pass GIL-released, a single int return. The 128-bit spelling: twice the
# bit positions; unrelated distances roughly double while the near-dup
# bands grow sublinearly (measured: document 3 bits vs 64-bit 4, sentence
# 20 vs 14), so the separation between near-dup and unrelated widens,
# the shape for corpora whose 64-bit bands overlap. Same contract
# otherwise (deterministic, order-invariant, empty → 0, (a ^ b).bit_count()
# for the distance; thresholds corpus-dependent).
def simhash128(text: str) -> int: ...

# The recall-side near-dup complement to the simhash family (simhash is
# the precision side; minhash recalls similar shingle sets at corpus
# scale, the quantity an LSH-banding table -- caller state, tors stays
# stateless -- buckets on). num_perm min-hashes over shingle_size-token
# word shingles (the tf_idf/bm25 UAX #29 token stream, lowercased, each
# window hashed under the injective length-prefixed framing); each element is min over shingles of
# (a_i * x + b_i) mod (2^61 - 1), x the shingle's XXH64 (frozen-spec,
# deterministic across processes/machines/versions), (a_i, b_i) derived
# from seed by a pinned SplitMix64 stream. The signature is
# deterministic given the tokenizer's Unicode tables (the crate's UAX
# #29 segmentation via unicode-segmentation, plus the Rust toolchain
# std's White_Space and case folding): identical across processes,
# machines, and platforms within one tors build, but a build with another
# rustc or a release that bumps unicode-segmentation can assign,
# reclassify, or drop a codepoint from a table and so change signatures
# (re-fingerprinting every affected document) -- re-baseline persisted
# signatures/LSH tables on every tors upgrade or rebuild (a wheel's rustc
# UCD is not inspectable from the outside).
# The agreement fraction of two signatures estimates their shingle-set
# Jaccard similarity with standard error sqrt(J(1-J)/num_perm) (~0.044
# at 128). Empty text / whitespace only / fewer tokens than
# shingle_size: every element 2**64 - 1 (the empty-set sentinel,
# outside the affine range). num_perm in [1, 1024]
# and shingle_size >= 1, else ValueError (an in-range value out of
# bounds); an int outside the i64 range the binding extracts raises
# OverflowError instead (pyo3, the truncate_to_bounds-identical
# pattern); seed is any int reduced mod
# 2**64 (two's complement for negatives), and all three ride __index__
# (numpy integers work; bool is rejected with TypeError in every
# position, including as an __index__ result; a raising __index__
# propagates). GIL: borrow + validation under the GIL, the whole pass
# under one detach, then the num_perm-element int list. Async twin:
# tors.aio.minhash_signature.
#
# method picks the engine: "xxh" (default) is the classic
# k-permutation sweep described above, byte-identical to every pre-method
# signature ever produced; "superminhash" is Ertl's SuperMinHash
# (arXiv 1706.05698), the in-place incremental sampling scheme whose
# agreement estimator is unbiased like the classic one but carries up to
# ~half the variance for small sets (the paper's alpha(m, u) factor).
# The two engines' signatures are NOT cross-compatible: rows from
# different methods (or different num_perm values -- the SuperMinHash
# permutation structure depends on m, so it has no prefix property) must
# never be compared, banded, or mixed; that is a caller error no cheap
# runtime check can catch (rows are opaque ints), so it is a
# documentation contract. Each engine is deterministic and
# self-consistent: identical text at identical parameters gives
# identical rows within one tors build.
#
# bits is b-bit compression (Li and König, WWW 2010): None (default)
# returns the full u64 rows, byte-identical to the unmasked output; an
# int in [1, 63] keeps the LOWEST bits of every row, and the paired-row
# agreement estimator then needs the 2^-b chance correction
# (minhash_jaccard applies it). bits is defined only over the classic
# engine's rows (uniform over [0, 2**61), whose low bits are exactly
# uniform): method="superminhash" with bits set is a ValueError. bits
# outside [1, 63] (None included is fine): ValueError; bool or a
# non-int: TypeError.
def minhash_signature(
    text: str,
    *,
    num_perm: int = 128,
    shingle_size: int = 3,
    seed: int = 0,
    method: Literal["xxh", "superminhash"] = "xxh",
    bits: int | None = None,
) -> list[int]: ...

# The paired-row Jaccard estimator over two minhash_signature
# signatures. bits=None counts rows equal at full width and returns the
# agreement fraction (the one-expression estimator the api docs spell).
# bits=b (1..=63) is the b-bit estimator over b-bit-compressed rows
# (Li and König, WWW 2010): masked rows agree with probability
# J + (1 - J) * 2^-b, so the returned estimate applies the chance
# correction (p_hat - 2^-b) / (1 - 2^-b) -- unbiased, but able to land
# slightly NEGATIVE at true similarity zero (a finite sample's chance
# term can exceed the observed agreement); threshold callers should
# compare raw agreement fractions instead. The variance is at most ~3x full
# rows once b >= log2(1/J). Both signatures must be equal-length and
# non-empty, else ValueError naming the lengths; elements ride the
# strict int convention (lsh_candidates's: negative ValueError, past
# 2**64 - 1 OverflowError, non-int including bool TypeError). Mixing
# signatures from different engines, parameters, or seeds is a caller
# error nothing here can detect, so the contract is documentation. Both
# row walks are bounded at the shared 1,000,000-row batch bound and never
# trust a reported __len__: a Sequence yielding past the batch bound
# raises a catchable ValueError.
# O(len(sig_a)) integer comparisons: no aio twin (the
# lsh_probability stay-sync class -- the thread hop costs more than the
# call).
def minhash_jaccard(
    sig_a: Sequence[int], sig_b: Sequence[int], *, bits: int | None = None
) -> float: ...

# The Consistent Weighted Sampling signature (Ioffe, ICDM 2010;
# Shrivastava, NeurIPS 2016) of the token MULTISET -- the frequency-aware
# complement to minhash_signature. The binary MinHash reads a document as
# its token SET (a token repeated thrice is one element, indistinguishable
# from a single occurrence); the weighted engine reads the counts, and
# the fraction of permutations whose (token, active-index) pairs AGREE
# estimates the GENERALIZED Jaccard
# similarity sum_k min(w_a, w_b) / sum_k max(w_a, w_b): 'aaa' counts
# thrice, and a document holding it three times is genuinely more similar
# to one holding it four times than to one holding it once. Input
# spellings, all one multiset: str (tokenized by the crate's one UAX #29
# word stream, the tf_idf/bm25 tokenizer, lowercased; each occurrence a
# count); a sequence of str (each element ONE occurrence, no
# re-tokenization -- a caller's domain-specific segmenter weighs exactly
# as given); a mapping of str to a non-negative finite number (explicit
# weights, fractional allowed; zero excludes the token; NaN, infinity,
# and negatives are ValueError; bool values are TypeError). Returns
# 2 * num_perm rows, the winner pair (token_hash, active index t) per
# permutation: the token's identity is the crate's one XXH64 contract
# over the single-token frame, t the integer active index emitted as its
# f64 bit pattern (an injective encoding, so fractional-weight
# signatures compare exactly too). Empty text, an empty list, an empty
# mapping, or all-zero weights: every row 2**64 - 1 (the empty-multiset
# sentinel). Engine: per permutation j and token hash h with weight w,
# five SplitMix64 draws from the XXH64 frame [seed, j, h] give
# r, c ~ Gamma(2, 1) and beta ~ U(0, 1); t = floor(ln(w)/r + beta),
# y = exp(r*(t - beta)), z = y*exp(r), a = c/z; the permutation's sample
# is the token minimizing a (ties, measure-zero, break to the lowest
# token hash: tokens sweep in ascending-(hash, weight) order). The
# estimator's consistency is Ioffe's theorem; the engine has NO prefix
# property and is NOT cross-compatible with the binary engines'
# signatures -- the generalized Jaccard is a different quantity than the
# Jaccard, and minhash_weighted_jaccard is the only estimator that reads
# these rows. num_perm in [1, 1024] (ValueError; __index__ accepted,
# bool rejected); seed is any int or None, None meaning the fixed
# default seed 0 -- no random entropy anywhere (the draws are
# hash-derived), so the same input at the same parameters is the same
# signature across processes on one build and platform. Not claimed:
# bit identity across platforms or math-library versions (the engine
# evaluates ln/exp through the platform C math library, not required
# correctly rounded, so a 1-ULP difference can cross the floor of the
# active index t or flip the argmin). A str input also rides the same
# std/unicode-segmentation table boundary as minhash_signature (stated
# there with its re-baseline rule); a sequence or mapping of tokens is
# weighed exactly as given. Mapping keys
# must be str and sequence elements str (TypeError otherwise). Cost:
# O(tokens) hashing to count the multiset plus O(num_perm *
# distinct_tokens) in the ICWS sweep. GIL: the input
# walk and validation under the GIL, the count + sweep pass under one
# detach, then the 2*num_perm-element int list.
def weighted_minhash_signature(
    text_or_tokens: str | Sequence[str] | Mapping[str, float],
    *,
    num_perm: int,
    seed: int | None = None,
) -> list[int]: ...

# The generalized-Jaccard estimator over two weighted_minhash_signature
# signatures: the fraction of permutations whose (token_hash,
# active-index) pairs agree (Ioffe's consistency property). Both
# signatures must be equal-length, even-length, and non-empty
# (ValueError naming the shape -- an odd row count is not an ICWS
# signature); the result is in [0.0, 1.0] and estimates
# sum_k min(w_a, w_b) / sum_k max(w_a, w_b) over the two token multisets.
# The row walks are bounded at the shared 1,000,000-row batch bound and
# never trust a reported __len__: a Sequence yielding past the batch bound
# raises a catchable ValueError.
# O(len(sig_a) / 2) integer comparisons: no aio twin (the
# lsh_probability stay-sync class).
def minhash_weighted_jaccard(sig_a: Sequence[int], sig_b: Sequence[int]) -> float: ...

# The Hamming distance between two simhash fingerprints (the values
# simhash64/simhash128 return): the count of bit positions at which they
# differ. Zero means an identical fingerprint (the near-dup gate's "same
# token multiset" equality: same words, any order, any whitespace);
# small distances are the near-duplicate band whose calibration is
# corpus-dependent (see simhash64's measured anchors). Both spellings
# are supported, but a pair must come from ONE: mixing a 64-bit with a
# 128-bit fingerprint raises ValueError (classified by magnitude -- only
# a 128-bit fingerprint can be >= 2**64 -- which catches the real mixup;
# the arithmetic itself is width-blind). Non-int (including bool):
# TypeError; negative: ValueError (fingerprints are unsigned); past
# 2**128: OverflowError. No aio twin: the whole work is one
# xor-and-popcount over two ints, less than the extraction itself.
def simhash_distance(a: int, b: int) -> int: ...

# The Jaccard index of the two texts' width-token WORD shingle sets,
# |A ∩ B| / |A ∪ B| -- Broder 1997's resemblance, the exact quantity
# minhash_signature estimates. Word shingles (not character shingles):
# near-duplicates preserve word sequence where a reflow shifts character
# k-grams wholesale. Tokens are the crate's one real-word tokenizer (UAX
# #29 word segments, whitespace-only segments skipped), each lowercased
# and NFC-canonicalized (the grounding layer's matching form), so case
# and whitespace shape are invisible and NFC-equivalent inputs behave
# identically. Identical shingle sets 1.0, disjoint 0.0; the empty-set
# convention: two token-free texts (empty, whitespace-only, or fewer
# tokens than width) score 1.0 (∅ ⊆ ∅), exactly one token-free side 0.0.
# width must be >= 1 (ValueError); a width past 1024 over a stream that
# fills the window raises the same sweep-budget ValueError
# minhash_signature raises. Non-str: TypeError; lone surrogates:
# UnicodeEncodeError (the crate-wide str-borrow contract).
def shingle_jaccard(a: str, b: str, *, width: int = 3) -> float: ...

# The Dice coefficient of the same shingle sets, 2|A ∩ B| / (|A| + |B|):
# the same agreement Jaccard measures, weighted toward the small-set
# side. Everything else -- tokenization, normalization, the empty-set
# convention, the width and str-borrow bounds, the GIL model --
# shingle_jaccard's exactly.
def shingle_dice(a: str, b: str, *, width: int = 3) -> float: ...

# Greedy keep-first near-duplicate dedup over a sequence of strings, the
# small-candidate-set scope the doctrine allows (O(n^2) worst case:
# simhash/minhash score every pair, shingle uses an exact in-call prefix
# filter; O(total input) retained, NO persistent index -- the LSH banding
# table a corpus-scale pipeline builds on these signatures is caller
# state, docs/design.md's scope cut; beyond tens of thousands of
# candidates, generate candidates from minhash_signature output with
# lsh_candidates, then score them here). All
# three methods share the grounding normalization policy (lowercase +
# NFC), so a method switch cannot silently change what "same text"
# means:
# - "simhash" (default): duplicates when the Hamming distance between
#   the 64-bit fingerprints of the folded texts is at most
#   floor((1 - threshold) * 64) (threshold 0.9 -> 6 bits);
# - "shingle": duplicates when the EXACT Jaccard index of the 3-token
#   word-shingle sets is at least threshold (the threshold comparison
#   is float: a pair whose exact Jaccard rounds up to exactly the
#   threshold merges; the error is at most one ulp in the merge
#   direction, never the data-loss direction);
# - "minhash": duplicates when the agreement fraction of the two
#   128-permutation minhash_signature signatures (shingle_size 3,
#   seed 0) is at least threshold -- the estimated Jaccard (standard
#   error sqrt(J(1-J)/128)) for corpora too wide to intersect pairwise.
# threshold must be in [0.0, 1.0] (NaN refused), else ValueError; an
# unknown method raises ValueError naming every choice; a non-str
# element or bare-str corpus raises TypeError. Empty list -> the empty
# result; all-identical input keeps exactly the first text; two token-free
# texts (empty, whitespace-only) are duplicates of each other (the
# empty-set convention), whose 0.0 side (exactly one token-free text)
# is a shingle/minhash special case: under the simhash method
# token-free text fingerprints to 0, and at a low enough threshold it
# can merge with a real text. Deterministic (input order is the
# tie-break).
def dedup_near_dup(
    texts: Sequence[str],
    *,
    threshold: float = 0.9,
    method: Literal["simhash", "shingle", "minhash"] = "simhash",
) -> DedupResult: ...

# MinHash LSH banding: the near-duplicate candidate generator, the
# stateless companion to minhash_signature (Broder, Glassman, Manasse,
# and Zweig, "Syntactic Clustering of the Web", WWW 1997; Leskovec,
# Rajaraman, and Ullman, "Mining of Massive Datasets", ch. 3). Cuts every
# signature into `bands` bands of `rows` rows -- every signature's length
# MUST equal bands * rows, exactly what minhash_signature returns at
# num_perm=bands*rows -- hashes each band's rows to a bucket key (XXH64
# seed 0 over the length-prefixed little-endian row frame, the crate's
# one hashing contract, fixed seed, no rng handle), and returns every
# pair sharing at least one bucket. Deterministic: same signatures in,
# same pairs out, every call, every process (permuting the input permutes
# the same relation). One stateless pass: no table kept across calls, no
# insert/query surface (datasketch's persistent MinHashLSH is that
# incremental shape; tors deliberately ships only the one-shot pass).
#
# FALSE POSITIVES BY DESIGN, stated plainly: dissimilar signatures CAN
# become candidates -- r rows agreeing by chance is the S-curve itself
# (see lsh_probability), and a 64-bit band-key collision over different
# row frames is possible at ~k^2/2^65 over k distinct keys. The output is
# a recall-biased filter to SCORE downstream (shingle_jaccard,
# dedup_near_dup), never a verdict.
#
# Bounds: bands and rows each at least 1, their product at most
# 2**32 - 1 (u32::MAX; else ValueError naming the product), and every
# signature's length equal to bands * rows, else ValueError before any
# work; the two shape parameters ride __index__ (int-likes work, bool
# rejected). Signature elements are STRICT (the bytes-element surfaces'
# convention): exact non-negative ints within 2**64 - 1 (negative:
# ValueError, past the range: OverflowError, non-int including bool:
# TypeError; no per-element __index__ dispatch, so numpy int-likes convert
# first). The signatures walk is bounded and never trusts a reported
# __len__: at most 1,000,000 signatures, each signature at most its
# declared bands * rows rows, and at most 67,108,864 rows (2**26) across
# the whole batch; an empty signatures list accepts any valid shape. An
# outer or inner Sequence yielding past its bound aborts with a catchable
# ValueError. The cap check runs after processing each yielded item
# (per-item errors keep precedence) and admits one row past the remaining
# budget to the aggregate guard, so the transient extraction peak is
# bounded by 67,108,864 + 2 rows.
# Cost: O(n * num_perm) band hashing plus O(bands * n log n)
# comparisons to order flat postings, then pair emission ONLY inside shared
# buckets; memory O(n + pairs).
#
# GIL: the signature walk (one int extraction per element) and the bounds
# validation under the GIL, the whole banding pass under one detach, then
# the O(pairs) tuple-list marshalling.
def lsh_candidates(signatures: list[list[int]], *, bands: int, rows: int) -> CandidatePairs: ...

# The banding S-curve as a pure formula: the probability that two
# signatures with Jaccard similarity s share at least one of `bands`
# band buckets of `rows` rows, 1 - (1 - s**rows)**bands (Mining of
# Massive Datasets ch. 3; datasketch's parameter-tuning docs spell the
# same curve). Use it to PICK bands/rows for a target threshold. The ends
# are exact: s = 0.0 gives 0.0, s = 1.0 gives 1.0 (identical signatures
# are always candidates). s must be in [0.0, 1.0] (NaN refused) and
# bands/rows at least 1, else ValueError. Pure float arithmetic over two
# ints: no detach, no aio twin (the thread hop would cost more than the
# call, the simhash_distance stay-sync class).
def lsh_probability(s: float, *, bands: int, rows: int) -> float: ...

# The approximate similarity threshold where the S-curve takes its step,
# (1/bands)**(1/rows) (Mining of Massive Datasets ch. 3; datasketch's
# docs carry the same formulation). An approximation, not an inversion of
# lsh_probability: pairs at this similarity are candidates with
# probability NEAR the curve's midpoint, not exactly 0.5. Pick a shape
# here, then verify the actual curve with lsh_probability. Pure float
# arithmetic over two ints: no detach, no aio twin.
def lsh_threshold(*, bands: int, rows: int) -> float: ...

# Stateless: no vocabulary/vectorizer object persists between calls.
# Tokenization: UAX #29 word segments, non-whitespace only, lowercased
# (Unicode-correct str.lower, not ASCII-only). TF is the raw term count
# per document (not length-normalized). IDF is the scikit-learn-style
# smoothed formula ln((1 + N) / (1 + df)) + 1 (N = corpus size, df = document
# frequency): not the textbook ln(N/df), which gives a
# term in every document an IDF of exactly 0; smoothing keeps that case
# strictly positive while still favoring rarer terms. score(t, d) =
# tf(t, d) * idf(t). Output is sparse: one (term, score) list per
# document, alphabetically sorted, holding only that document's own
# terms, never a vocabulary-size-by-corpus-size dense structure. Empty
# corpus -> []; an empty-string document -> [] at its position (the
# output always has exactly len(corpus) entries). strip_accents=True
# folds each token with tors.strip_accents' core: canonical decomposition,
# every combining mark dropped, recomposed ("café" -> "cafe", and an
# already-decomposed token folds too: not the short-circuit bug
# scikit-learn's own strip_accents_unicode has). The recomposition keeps
# Hangul syllables as syllables rather than leaving them as jamo.
# stemmer names a Snowball algorithm applied after lowercasing/accent-
# folding; an unrecognized name raises ValueError naming every valid
# choice. lemma_dict is a caller-supplied word -> lemma map applied last
# (after stemming, if any): tors does not bundle a lemma dictionary (that
# needs a per-language dataset or POS model, out of scope); it only
# applies one you supply, the same shape replace_many takes a
# caller-supplied replacement map instead of a bundled one. All three
# default off, reproducing the original lowercase-only tokenization
# exactly. No stop-word removal or n-grams.
#
# lemma_dict accepts a raw dict[str, str] (materialized fresh every call)
# or a CompiledLemmaDict (built once, reused across calls at O(1) cost per
# call thereafter): see CompiledLemmaDict below for why this exists: a
# realistic 20,000-entry lemma table costs roughly 1.5ms to materialize,
# and a raw dict pays that on every call.
class CompiledLemmaDict:
    """A pre-built `lemma_dict` mapping: the `re.compile()` answer to
    tf_idf/bm25_rank/apply_pipeline's `lemma_dict` cost: build once,
    reuse across many calls instead of re-materializing the same Python
    dict into a Rust map on every call. Immutable once constructed."""

    def __init__(self, mapping: dict[str, str]) -> None: ...
    def __len__(self) -> int: ...
    def __repr__(self) -> str: ...

def tf_idf(
    corpus: list[str],
    *,
    strip_accents: bool = False,
    stemmer: StemmerLanguage | None = None,
    lemma_dict: dict[str, str] | CompiledLemmaDict | None = None,
) -> list[list[tuple[str, float]]]: ...

# A reranking primitive, not a search index: recomputes corpus statistics
# from scratch every call, the right shape for scoring a small,
# already-retrieved candidate set (tens to a few hundred documents) against
# one query: the wrong shape for a large corpus queried repeatedly (reach
# for a real search engine, e.g. tantivy, for that; tors does not build
# persistent index objects). Okapi bm25, the always-non-negative "+1" IDF
# variant (ln((N - df + 0.5) / (df + 0.5) + 1), not the classic form, which
# goes negative for a term in over half the corpus). k1 (>= 0, default 1.5)
# tunes term-frequency saturation; b (in [0, 1], default 0.75) tunes length
# normalization: both are Lucene/Elasticsearch's own defaults. Returns
# (index, score) for every document (no top-k cutoff: slice/sort
# yourself), sorted by score descending, ties broken by ascending original
# index. Tokenization: the same "real word token, lowercased" convention
# tf_idf uses. Empty corpus -> []; empty query -> every document scores
# 0.0 (not an error). No claim about retrieval/relevance quality for any
# particular corpus or query: a correct implementation of a well-known
# ranking formula, not a model-quality promise.
#
# strip_accents/stemmer/lemma_dict: tf_idf's exact same opt-in knobs,
# applied identically to query and every corpus document (required for the
# scores to mean anything, not just a style choice), all default off.
def bm25_rank(
    query: str,
    corpus: list[str],
    *,
    k1: float = 1.5,
    b: float = 0.75,
    strip_accents: bool = False,
    stemmer: StemmerLanguage | None = None,
    lemma_dict: dict[str, str] | CompiledLemmaDict | None = None,
) -> list[tuple[int, float]]: ...


# Rank fusion + the IR ranking metrics, the retrieval-family companions to
# bm25_rank (rank-space arithmetic over ids, no scores, no index, stateless).

# Reciprocal Rank Fusion (Cormack, Clarke & Buettcher, SIGIR 2009,
# https://cormack.uwaterloo.ca/cormacksigir09-rrf.pdf): fuses multiple ranked
# lists of hashable doc ids into one ranking,
# score(d) = sum over lists of 1 / (k + rank(d)) -- ranks 1-based, k=60 the
# paper's own default, and RANKS ONLY, never raw scores (raw scores from
# different retrieval systems are not comparable; ranks are). Returns
# (id, score) for every distinct id across all lists, sorted by fused score
# descending, ties broken by earliest first appearance across the lists in
# caller order (a point the paper leaves open, pinned here as contract).
# Returned ids are the original objects; dedup and equality follow Python's
# own dict/set semantics (1, True, and 1.0 are the same id). A doc absent
# from a list contributes no vote from it; a doc ranked twice in one list
# votes once, at its first occurrence.
#
# weights= (the weighted-RRF extension, Elasticsearch's RRF-retriever weight
# shape) optionally carries one positive finite float per list: each list's
# vote becomes w_i / (k + rank(d)). weights=None (the default) is the paper's
# original fusion exactly (all weights 1.0; outputs byte-identical, pinned).
# A duplicate id votes once per LIST, weighted by THAT list's weight (the
# dedup-first contract, extended). A zero, negative, NaN, or infinite weight
# is a ValueError (strictly positive finite; a zero-weight list is a
# miscounted retriever list, the k < 1 class), a length mismatch with
# ranked_lists is a ValueError naming both sides, and a non-sequence weights
# (a bare str included) or a non-numeric entry is a TypeError. A legal
# denormal weight can underflow a doc's every vote to exactly 0.0
# (5e-324/61 rounds away at any rank): the id still appears, as a
# 0.0-score pair ordered last (score descending, ties by first appearance)
# -- emission follows vote existence, not score positivity. bytes are a
# sequence of ints and launder to their code points (the int-extraction
# convention, weights=b"12" == weights=[49.0, 50.0]); a bare str is refused.
#
# k must be >= 1 (ValueError); ranked_lists must be a non-empty list of
# lists (fusing zero lists is a ValueError -- the merkle_root "root of no
# chunks" precedent: a zero-list call is almost certainly an upstream bug --
# while an individual empty list is legal and contributes no votes, the
# "this retriever returned nothing" shape). ranked_lists itself must be a
# list and each entry a list (TypeError otherwise, the bm25_rank corpus
# discipline); an unhashable id raises TypeError (Python's own hash error).
#
# GIL note: one GIL-held walk of every list (Python-object hashing IS
# interpreter work: the content_hash arg-walk class) plus the weights walk
# and validation when supplied, the score accumulation + sort under one
# py.detach, then the O(distinct-ids) tuple marshalling.
def rank_fuse[T: Hashable](
    ranked_lists: list[list[T]], *, k: int = 60, weights: Sequence[float] | None = None
) -> list[tuple[T, float]]: ...

# Normalized discounted cumulative gain at k (Järvelin & Kekäläinen, ACM
# TOIS 20(4), 2002), in [0.0, 1.0]. ranked is a list of ids (best first);
# relevant is a set of relevant ids -- binary relevance 1.0 -- or, with
# gains, the baseline set whose members a graded gains dict overrides: the
# gain of id d is gains[d] when the dict contains it, else 1.0 when d is in
# relevant, else 0.0. The DCG uses the paper's log2 discount, rank 1
# undiscounted: DCG@k = sum over i in 1..k of gain_i / log2(i + 1), over the
# linear gain function (for binary relevance the paper's exponential
# 2^rel - 1 variant is identical). The ideal DCG sorts the complete judged
# pool -- every id in relevant (at its gain) plus every gains key --
# descending and discounts the same way.
#
# duplicates="deduplicate" (default) folds repeated ids inside ranked to
# their first occurrence, compacting later ids upward (the same dedup-first
# contract rank_fuse keeps). duplicates="preserve_positions" keeps every
# ranked slot at its original position and scores repeat occurrences of an
# already-seen id as gain 0.0, preserving len(ranked).
#
# k=None (the default) scores the whole ranking; k is clamped to the
# effective ranking length (deduplicated length under "deduplicate",
# original len(ranked) under "preserve_positions"). Edge inputs are
# well-defined zeros: an empty ranked, an empty relevant (with no gains),
# and the zero-ideal-DCG case (nothing judged relevant) all answer 0.0.
# Legal finite gains can be so large the DCG and IDCG sums overflow to +inf
# (three gains of 1e308, or two of 1.7e308); the normalization saturates
# instead of dividing inf/inf (NaN): when either sum is non-finite the score
# is 1.0 if DCG >= IDCG else 0.0, and a finite ratio clamps to [0.0, 1.0].
# k < 1, an unrecognized duplicates value, and a negative or non-finite
# gains value raise ValueError; a non-list ranked, a non-set relevant
# (exactly set or frozenset), a non-dict gains, a non-numeric gains value,
# a non-str duplicates value, or an unhashable id raise TypeError.
#
# GIL note: the per-position gain walk (one __contains__/dict lookup per
# unique ranked id -- interpreter hashing) under the GIL, the DCG/IDCG
# arithmetic under one py.detach, a single float out.
def ndcg_at_k[T: Hashable](
    ranked: list[T],
    relevant: set[T] | frozenset[T],
    *,
    k: int | None = None,
    gains: dict[T, float] | dict[T, int] | None = None,
    duplicates: DuplicatePolicy = "deduplicate",
) -> float: ...

# Reciprocal rank of the first relevant result (1/rank, ranks 1-based),
# 0.0 when no ranked result is relevant -- and for an empty ranked: the
# same well-defined zero. duplicates="deduplicate" (default) folds repeated
# ids to their first occurrence; duplicates="preserve_positions" keeps
# repeat slots at their original positions as misses. relevant is exactly a
# set or frozenset of ids (TypeError otherwise); an unrecognized duplicates
# raises ValueError; a non-str duplicates or an unhashable id raises
# TypeError.
#
# GIL note: the per-position membership walk under the GIL, the arithmetic
# under one py.detach, a single float out.
def mrr[T: Hashable](
    ranked: list[T],
    relevant: set[T] | frozenset[T],
    *,
    duplicates: DuplicatePolicy = "deduplicate",
) -> float: ...

# recall@k: |relevant ∩ ranked[:k]| / |relevant|. Under
# duplicates="deduplicate" (default) repeated ids fold to their first
# occurrence; under duplicates="preserve_positions" repeat slots stay at
# their original positions as misses (not counted twice). A k past the
# ranking's length simply uses every available position. Edge inputs are
# well-defined zeros: an empty ranked and an empty relevant both answer 0.0.
# k < 1 and an unrecognized duplicates raise ValueError; a non-set relevant,
# a non-str duplicates, or an unhashable id raise TypeError. Same GIL model
# as mrr.
def recall_at_k[T: Hashable](
    ranked: list[T],
    relevant: set[T] | frozenset[T],
    k: int,
    *,
    duplicates: DuplicatePolicy = "deduplicate",
) -> float: ...

# precision@k: |relevant ∩ ranked[:k]| / min(k, len(ranked)) -- trec_eval's
# own convention for a run shorter than k: a system that returned fewer
# results is not punished for positions it never filled. Under
# duplicates="deduplicate" (default) repeated ids fold to their first
# occurrence and the denominator uses the deduplicated length clamped to k;
# under duplicates="preserve_positions" repeat slots stay at their original
# positions as misses and the denominator uses the original min(k,
# len(ranked)). Edge inputs are well-defined zeros: an empty ranked and an
# empty relevant both answer 0.0. k < 1 and an unrecognized duplicates raise
# ValueError; a non-set relevant, a non-str duplicates, or an unhashable id
# raise TypeError. Same GIL model as mrr.
def precision_at_k[T: Hashable](
    ranked: list[T],
    relevant: set[T] | frozenset[T],
    k: int,
    *,
    duplicates: DuplicatePolicy = "deduplicate",
) -> float: ...

# Score-based fusion, the score-space sibling of rank_fuse (same id
# table, same first-appearance tie-break, same emission contract; raw
# similarity scores consumed instead of ranks). Three methods:
#
# - "combmnz" (the default), Fox & Shaw, "Combination of Multiple
#   Searches", TREC-2 1994: score(d) = lists(d) x sum_i w_i x
#   norm_i(d) -- CombSUM x the containing-list count, norm min-max per
#   list over the list's OWN scores. The best of the score-based family
#   in Cormack/Clarke/Büttcher's SIGIR 2009 comparison, hence the
#   default.
# - "borda": the rank-based count, score(d) = sum_i w_i x (n - rank)/n
#   (ranks 1-based over the DEDUPLICATED list). Deliberately RANK-based:
#   Borda counts are defined over positions; the (n - rank)/n spelling
#   only rescales the count to [0, 1) so a weight means the same thing
#   over lists of any length.
# - "linear": Elasticsearch's linear-retriever pattern, score(d) =
#   sum_i w_i x norm_i(d), no MNZ multiplier.
#
# Conventions (pinned in tests/test_score_fusion.py): a zero-range list
# (every score equal, a single-entry list included) normalizes to the
# neutral midpoint 0.5; negative scores are LEGAL (min-max maps any
# finite range onto [0, 1]); non-finite scores (NaN, both infinites)
# raise ValueError; a range that itself overflows saturates instead of
# dividing inf/inf (the overflowed numerator answers exactly 1.0, the
# ndcg_at_k saturating-ratio precedent). A duplicate id folds to its
# FIRST occurrence per list (its first score stands; the same id in a
# different list votes again with its own score). weights: one positive
# finite float per list (strictly positive finite, rank_fuse's own
# domain; ValueError otherwise, TypeError for a non-sequence or
# non-numeric entry; weights=None is the all-1.0 unweighted fusion
# EXACTLY, byte-identical, pinned). k=None returns every distinct id;
# k=N the top N (k < 1: ValueError). scored_lists must be a non-empty
# list of lists of (id, score) pairs (zero lists: ValueError; a
# malformed pair or a non-numeric score: TypeError; an unhashable id:
# TypeError, Python's own hash error). Emission is vote-existence: one
# (id, score) pair per distinct id, a fused 0.0 (Borda's last place, an
# underflowed denormal weight) included, ordered last; order is fused
# score descending, ties by earliest first appearance across the lists
# in caller order (rank_fuse's contract, extended).
#
# GIL note: one GIL-held walk of every pair (Python-object hashing IS
# interpreter work: the rank_fuse arg-walk class plus one score
# extraction per entry) plus the weights walk and validation when
# supplied, the per-list min-max + normalization + weighted accumulation
# + MNZ counts + sort under one py.detach, then the O(distinct-ids)
# tuple marshalling.
def score_fuse[T: Hashable](
    scored_lists: list[list[tuple[T, float]]],
    *,
    method: Literal["combmnz", "borda", "linear"] = "combmnz",
    weights: Sequence[float] | None = None,
    k: int | None = None,
) -> list[tuple[T, float]]: ...

# A stateless, general-purpose batch text preprocessor: every requested
# step fused into one GIL-released pass over the whole texts list. Pure
# function composition, not a re.compile()-style compiled-
# pipeline object (a stateful handle was considered and explicitly ruled
# out: every call re-describes and re-applies its steps fresh). Order:
# nfd -> lowercase -> strip_accents -> (stemmer / lemma_dict) ->
# collapse_whitespace, each skipped when its flag is off/None. nfd/
# lowercase/strip_accents are codepoint-level (run over the whole text);
# strip_accents uses tors.strip_accents' core, and with nfd=True together
# it keeps the decomposition nfd asked for instead of recomposing.
# stemmer/lemma_dict are word-level (walk UAX #29 word-boundary segments,
# transforming only real-word segments, preserving every other segment
# (punctuation, whitespace) verbatim, so the output stays readable prose).
# collapse_whitespace runs last, reducing every run of Python-whitespace-
# equivalent codepoints to one ASCII space (not tors.normalize's full
# pipeline: no CRLF folding, no blank-line collapsing, no strip).
#
# All six steps default off: apply_pipeline(texts) with nothing else is a
# true identity: the original texts list object comes back unchanged, not
# just content-equal output, the same zero-allocation contract normalize/
# quote/replace_many already give for their own no-op case. Empty texts ->
# []. A non-list argument or non-str element raises TypeError; an invalid
# stemmer name raises ValueError naming every valid choice; a non-dict
# lemma_dict, or one with a non-str key/value, raises TypeError.
#
# Relationship to tf_idf/bm25_rank: those two already fuse the same
# strip_accents/stemmer/lemma_dict knobs into their own tokenization:
# calling apply_pipeline first and then tf_idf/bm25_rank on the result
# tokenizes twice for no benefit. Reach for their own knobs when they're
# the only consumer; reach for apply_pipeline to preprocess text feeding
# anything else (chunk_text, find_patterns, your own logic).
def apply_pipeline(
    texts: list[str],
    *,
    nfd: bool = False,
    lowercase: bool = False,
    strip_accents: bool = False,
    stemmer: StemmerLanguage | None = None,
    lemma_dict: dict[str, str] | CompiledLemmaDict | None = None,
    collapse_whitespace: bool = False,
) -> list[str]: ...

# Classic phonetic-code algorithms (rphonetic, an Apache Commons Codec
# port): English/Latin-script-oriented heuristics, not general Unicode
# phonetics. Input is pre-filtered to ASCII letters before encoding
# (accents/non-Latin characters dropped, not encoded): this also works
# around a real, verified panic in rphonetic 4.0.0 on ordinary accented
# names ("José", "café", "Björk" all crash the raw crate; see
# src/phonetic_impl.rs). Empty input, or input with no ASCII letters,
# -> "". Deterministic; typically paired with levenshtein/jaro_winkler
# for name-matching/dedup pipelines (phonetic grouping first or
# alongside edit-distance scoring, not instead of it).
def soundex(text: str) -> str: ...
def metaphone(text: str) -> str: ...

# The full dual-key form of metaphone: Double Metaphone's alternate code
# carries the second plausible (typically non-Anglicized) pronunciation,
# so a name match on either key counts; two equal elements when there is
# only one pronunciation.
def double_metaphone(text: str) -> tuple[str, str]: ...

# NYSIIS (1970), strict commons-codec variant (codes capped at 6
# characters): a Soundex successor for name matching.
def nysiis(text: str) -> str: ...

# Daitch-Mokotoff Soundex (1985), the Jewish-genealogy standard for
# Central/Eastern European surnames. A list because the rule table
# branches on ambiguous transliterations: one name can encode to
# several 6-digit codes, and two names match if their lists intersect.
# Unlike soundex/metaphone, no-letters input is ["000000"] (each code
# padded to 6 digits), not "".
def daitch_mokotoff(text: str) -> list[str]: ...

# A Soundex variant with a finer-grained letter-to-digit mapping than
# classic soundex (more consonant classes distinguished, an uncapped
# code rather than soundex's fixed letter-plus-3-digit shape): a
# distinct algorithm, not a formatting variant. Same
# ASCII-letters-only pre-filter and upstream-panic-avoidance note as
# soundex.
def refined_soundex(text: str) -> str: ...


# The random-generation family. SECURITY CONTRACT, the same paragraph on
# every seeded surface: the default (no seed) draws fresh bytes from the
# operating system's CSPRNG on every call — no process or thread RNG state,
# so it is fork-safe, matching secrets' own per-call semantics — safe for
# keys, tokens, and secrets. seed= switches to a deterministic ChaCha20
# stream: the output becomes a pure function of (seed, arguments), fully
# predictable from the seed — a reproducible-test/fixture tool, NEVER safe
# for secrets, keys, or tokens (any adversary who learns the seed can
# reproduce the stream); the unseeded spelling is the secrets-safe one.
# The seed is any int-like — an int instance (bools, IntEnums) or any
# __index__ object, the same convention length accepts — reduced mod 2**64
# (two's complement for negatives).
# Length-first, uniformly: the four token spellings take the OUTPUT length
# ("I want a base62 id X characters long" is the whole call), and all four
# are one char-sampling engine — random_hex/random_b62/random_b64url are
# exactly random_string over their fixed alphabets (Lemire, no modulo
# bias). All eight are one GIL-released pass under py.detach (draw, plus
# sampling/formatting where a string is produced).
# The seed contract shared by every seeded spelling below: any int-like —
# an int instance (bools, IntEnums) or any __index__ object — reduced mod
# 2**64, or None for the unseeded OS-entropy spelling. A non-int-like seed
# raises TypeError naming the int-like (__index__) convention.
_SeedLike = int | SupportsIndex
def random_string(
    length: int, alphabet: str, *, seed: _SeedLike | None = None
) -> str: ...

# length lowercase hex characters ("0123456789abcdef"), uniform per
# character: exactly random_string(length, HEX_CHARS). Odd lengths are
# legal (a 31-char hex id is a real shape); even lengths are what
# digest-shaped keys want (every 2 chars exactly one byte).
# secrets.token_hex(n) is the same uniform distribution as random_hex(2*n)
# — different draws.
def random_hex(length: int, *, seed: _SeedLike | None = None) -> str: ...

# Exactly random_string(length, BASE62_CHARS): the [0-9A-Za-z] id spelling.
def random_b62(length: int, *, seed: _SeedLike | None = None) -> str: ...

# length characters uniform over the 64-char RFC 4648 §5 urlsafe alphabet
# (A-Za-z0-9-_, never + or /), every position unconstrained: the
# opaque-TOKEN contract, NOT a base64 encoding of N random bytes (an
# encoding's final char is constrained; '=' never appears; there is no
# padded= parameter — padding is an encoding concept, not a token
# concept). Callers wanting encodable random material: random_hex of even
# length (byte-exact via hex).
def random_b64url(length: int, *, seed: _SeedLike | None = None) -> str: ...

# An RFC 4122 v4 UUID string (36 chars, lowercase, hyphens at 8/13/18/23):
# 122 random bits, the uuid.uuid4() spelling. Deterministic under seed=
# (predictable — the security contract above).
def uuid4(*, seed: _SeedLike | None = None) -> str: ...

# An RFC 9562 v7 UUID string: 48-bit Unix-millisecond timestamp + 74 random
# bits. No seed parameter: the timestamp is external state (a seeded uuid7
# would still vary with the clock; the deterministic tool is uuid4(seed=...)).
# Probabilistically unique, NOT counter-monotonic: same-millisecond calls
# order by their random bits and a backwards clock step flows into the
# timestamp (uuid_utils' strict monotonicity is a different product
# promise). The caller-visible contract is the timestamp: the canonical
# string's first two dash-free groups, int(u[:8] + u[9:13], 16), are the
# call's Unix epoch milliseconds.
def uuid7() -> str: ...

# The uuid4 buffer spelling: the same 16 raw bytes uuid4 formats (version
# and variant nibbles set, NO canonical hyphenation) — for consumers who
# re-wrap the str back into bytes anyway (UUID(bytes=...), .hex() slicing):
# one native draw and the field layout, no format-then-reparse roundtrip.
# Same seed contract as uuid4 (any int-like, reduced mod 2**64) and the
# same security paragraph above (seed= is predictable, never for secrets).
# Fixed 16 bytes: no length argument, so the token spellings' memory-bound
# class does not exist here.
def uuid4_bytes(*, seed: _SeedLike | None = None) -> bytes: ...

# The uuid7 buffer spelling: the same 16 raw bytes uuid7 formats —
# 48-bit Unix-millisecond timestamp + 74 random bits, NO canonical
# hyphenation. The consumer slice shapes: the first 6 bytes big-endian are
# the timestamp (int.from_bytes(b[:6], "big")), and .hex()[:12] is its hex
# spelling. No seed parameter (uuid7's own rationale: the timestamp is
# external state); probabilistically unique, NOT counter-monotonic.
def uuid7_bytes() -> bytes: ...


# GIL note: one GIL-held walk of the items sequence (the standard str-in
# borrow class, O(items) handles, over any Sequence), then the set builds
# and the whole batch scan under one GIL-released pass, then a single int
# return: no marshalling class at all (the count_matches shape). The
# answer is the INDEX of the first item not built entirely from the two
# sets, -1 when all pass (empty batch answers -1 even when every item
# would offend); the scan short-circuits at the first offender,
# but the argument walk validates the whole sequence up front (a bad
# entry anywhere raises at the boundary, past a first offender or not).
# The walk is bounded (content_hash's protocol-walk cap, the same DoS
# backstop): a sequence that yields past the ceiling aborts with a
# generic ValueError instead of holding the GIL for an unbounded
# __iter__.
# Batch-only by design: per-item validation is under a detach round trip,
# so per-item calls would be slower than the regexes this replaces; the
# batch form — one detach, one pass — is the only shape that wins.
# Per-scalar engine with no normalization (normalize with tors.normalize
# first when NFC/NFD must agree, which still does not fold confusables:
# allow-list exactly the codepoints you mean); huge set spellings belong
# in module constants (define once, reuse the same string: the str-in
# borrow stays warm — the per-call set build itself is unchanged, its
# 10k-spelling sort unmeasured beyond the ASCII band). Both-bad
# precedence is extraction order: first beats rest, set-argument
# errors beat the items walk.
def first_invalid_charset(
    items: Sequence[str], *, first: str | None = None, rest: str
) -> int: ...

# The offender-detail spelling of the same scan: (item_index,
# char_position, offending_char) for the first offending item's FIRST
# offending position — the detail a rejection message needs (the
# consumer's per-character messages name the losing character and
# position) — None when every item passes. char_position is a CODEPOINT
# index within the item (the family's data model), never a UTF-8 byte
# offset, and may land inside a grapheme cluster (flag-partial (0, 1,
# "🇷") under rest="🇫"): do not slice at that position, build messages
# from (item, char); offending_char is that codepoint as a 1-char str. The empty
# item reports (i, 0, ""): no offending character to name, the char
# field empty exactly when the item is. Same engine, same walk, same
# one-detach batch pass and the same argument contract (byte-identical
# refusals) as the int spelling; the int answer is the tuple's item
# index, -1 exactly when the tuple is None. A == -1 test does not
# transfer from the int spelling (a tuple never equals -1): spell the
# check is None / is not None. See docs/api.md's
# "Building rejection messages".
def first_invalid_offender(
    items: Sequence[str], *, first: str | None = None, rest: str
) -> tuple[int, int, str] | None: ...

# Pinned common alphabets for first_invalid_charset: module constants, not
# functions (no signature to diff). The stub carries their type only —
# never their content: the live module is the single spelling of a
# 62-character alphabet, and the byte-exact contract pins live in
# tests/test_first_invalid_charset.py. See docs/api.md's "Common
# alphabets" for what ships, what deliberately does not (padded base64,
# UUID, digits), and why.
CHARSET_B62: str
CHARSET_B64URL: str
CHARSET_HEX_LOWER: str
CHARSET_HEX_MIXED: str
CHARSET_HEX_UPPER: str

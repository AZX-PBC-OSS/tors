"""Contract gate for ``tors.scrub_pii``: replace contact material (email
addresses, phone numbers) and credential material (the
evidence-backed api-key families) inside free text with correlation
tokens, the scrub an error excerpt or rejection message needs before it
reaches telemetry — the one store a data purge cannot reach.

What this gate pins (the contract is a port of a private consumer's
telemetry-safety module, pinned byte-identical to it at ``salt=""``):

- the email rule's grammar: the deliberately permissive local part, the
  greedy-backtracking domain split (``a@b.co9`` scrubs ``a@b.co`` and
  leaves the ``9``; ``a@b.c.d`` never matches), domains kept verbatim
  including their leading/doubled dots, and the fact that URLs, mailto
  links, and code spans get NO special treatment (whatever sits inside
  them matches).
- the phone rule's grammar, two matchers: INTERNATIONAL, anchored on a
  literal ``+`` (bare digit runs are order numbers and byte counts, and
  must survive), a digit directly after the ``+``, six or more middle
  class characters, and a final digit — the middle counts separators,
  so a long spelling matches on seven digits while ``+1234567`` never
  does — with the digit class in the Python-regex sense (every Unicode
  Nd decimal digit, not ASCII-only) and the token prefix being the
  ``+``-led match's first three CODE POINTS (``"+1 "`` for the
  international spelling of a NANP number, ``"+47"`` for a compact one;
  a domestic match's token is the digest alone (its head digits are
  the area code); and DOMESTIC (the extension past the
  source), un-plussed NANP shapes: a full run of exactly ten digits,
  or eleven with an ASCII leading ``1``, in any ``[-. ()]`` spelling,
  carrying at least one separator strictly between its first and last
  digit (an absorbed leading separator does not count, so a bare digit
  run is an id even at ten digits or behind a leading ``-``, ``.``,
  ``(``, or ``)``, and the requirement is what keeps a token's own
  digest hex unmatchable, so phone-only stays strictly idempotent), no
  partial match inside a longer run, and never firing behind a ``+``
  (international territory: match or the source's non-match).
- token shapes: ``@domain~<12 hex>`` for email, ``prefix~<12 hex>`` for
  phone (the prefix only on a ``+``-led match; a domestic token is
  the digest alone), ``<family prefix>~<12 hex>`` for a key (the prefix verbatim —
  the non-secret half that tells the operator WHICH credential to
  rotate); every digest is ``sha256(salt + match)`` truncated to 12 hex
  chars, so ``salt=""`` is the source chain's unsalted digest exactly —
  and ``salt=None`` salts EVERY rule (contacts, keys and the structured
  rules) with the one unified ``tors/scrub_pii/v1`` tag.
- the api_keys rule's grammar: the evidence-backed closed family set —
  OpenAI ``sk-``/``sk-proj-``/``sk-svcacct-``, Anthropic ``sk-ant-``,
  Google ``AIza``, Fireworks ``fw-``/``fw_``, Modal ``ak-``/``wk-``,
  GitHub ``ghp_``/``gho_``/``ghu_``/``ghs_``/``ghr_``/``github_pat_``,
  GitLab's documented token-prefix set (``glpat-``/``glagent-``/
  ``glsoat-``/``glrtr-``/``glcbt-``/``glptt-``/``glimt-``/``gloas-``/
  ``glft-``/``gldt-``/``glrt-``), the minted ``azxdev_``/``wd-``/``w-``/
  ``wa-`` shapes (the ``w-``/``wa-`` bands urlsafe-guarded, and the
  Cennan segmented ``cn-<12>.<43+>`` pair included),
  the major-service vendor grammars (Airtable ``pat<14>.<64+ hex>``,
  SendGrid ``SG.<22>.<43+>``, Standard Webhooks/Stripe
  ``whsec_``/``whsk_``, Hugging Face ``hf_``, Groq ``gsk_``, npm
  ``npm_``, PyPI ``pypi-AgE``, Slack ``xox?`` sections, Stripe
  ``sk/rk/pk_live|test_``), and marker-scoped ``Bearer`` JWTs (a bare
  ``eyJ`` never
  matches: one consumer's API legitimately carries eyJ-shaped non-secret
  cursors) — each a literal prefix plus a minimal ``[A-Za-z0-9_-]`` tail
  consumed maximally and tried longest-prefix-first with fall-through to
  the shorter heads the left boundary permits. The left boundary is
  three-state: a prefix glued to a preceding word char (``[A-Za-z0-9_]``)
  is that token's fragment and never fires (the ``xak-...`` cut), UNLESS
  that char ends a complete escape sequence (``%XX``, ``\\uXXXX``,
  ``\\xHH``, ``\\NNN`` octal, ``\\X``), an ANSI CSI sequence, or opens a
  ``-----BEGIN `` PEM head; a literal ``-`` admits the unambiguous vendor
  prefixes only, so hyphen-joined labels (``-AKIA...``) scrub while
  kebab-case prose (``locale-sk-...``) does not; anything else is a clean
  boundary. Logs carry keys inside JSON strings, .NET spellings, URL
  encodings, C byte-repr and octal spellings, and the escape's tail byte
  is formatting material, not a word.
- the rules contract: ``None`` = ``PII_RULES_DEFAULT`` in the canonical
  pipeline order
  (api_keys FIRST — a key's tail can spell a dash-separated domestic
  phone run and its local part an email, so the key pass must eat the
  whole credential before the contact passes scan — then email, then the
  opt-in STRUCTURED pass, then
  phone over its result); ``[]`` = the identity (the original object);
  duplicates deduped and order irrelevant; an unknown name is a
  ``ValueError`` naming the accepted set (``PII_RULES_ALL``).
- the structured rules (opt-in via ``PII_RULES_STRUCTURED`` /
  ``PII_RULES_ALL``): ``credit_card`` (ISO/IEC 7812 Luhn over 13-19
  digits with optional single space/hyphen separators), ``us_ssn`` (the
  SSA assignment rules over ``AAA-GG-SSSS``), ``iban`` (ISO 13616 country
  length + incremental MOD-97) and ``ipv4`` (four decimal octets
  0..=255) — each validated before it fires, each emitting its own
  non-secret prefix (``cc~``, ``ssn~``, ``iban~``, ``ipv4~``), all
  sharing the contact default salt, and the three exported presets
  asserted verbatim.
- the salt contract: ``None`` = tors's documented default constant (a
  known, non-secret tag) for contacts, keys AND structured rules;
  ``""`` = unsalted (source parity), and the digest is the only field a
  salt touches.
- identity: no rule firing returns the original object.
- idempotence, pinned as it true is: the output is a fixed point
  UNLESS an email token is immediately followed by @-shaped text (two
  reachable shapes: two adjacent email matches, and a match whose end
  is followed by an unmatched `@`-run whose own local part the match
  consumed) — a token's digest hex is local-part material, so a second
  pass fires once more on that boundary; scrubbing twice always
  converges (the second output is a fixed point), and phone-only is
  strictly idempotent. The structured rules are strictly idempotent on
  their own; in the full pipeline the domestic group re-cut can expose
  one further candidate on the second scrub (pinned in
  ``src/pii_impl.rs``), and it converges there too.
- the argument boundary: lone surrogates in ``text`` are neutralized 1:1
  to ``U+FFFD`` (the crate-wide total str contract for scrubbing), so a
  surrogate-bearing input returns valid UTF-8 with every match around it
  still scrubbed; a surrogate in a CONFIG parameter (``salt=``,
  ``rules=``, ``families=``) is still refused with
  ``UnicodeEncodeError``. The source chain leaves surrogate text
  untouched; tors's neutralization is pinned in its own right, not as a
  divergence from the reference.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from collections.abc import Sequence

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from reference import (
    SCRUB_PII_DEFAULT_SALT,
    SCRUB_PII_ORACLE_UCD,
    _scrub_phone_token,
    reference_scrub_pii,
)
from reference import SCRUB_PII_EMAILS as EMAILS
from reference import SCRUB_PII_PHONES as PHONES
from reference import SCRUB_PII_SEPARATORS as SEPARATORS
from tors import (
    KEY_FAMILIES,
    PII_RULES_ALL,
    PII_RULES_DEFAULT,
    PII_RULES_STRUCTURED,
    CompiledRedactor,
    Rule,
    scrub_pii,
    scrub_pii_report,
)


# The unsalted digest (salt=""), spelled directly against hashlib so the
# expected tokens below are derived independently of both tors and the
# reference oracle: a third transcription of the construction.
def _hex12(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:12]


def _email_token(match: str, salt: str = "") -> str:
    local, sep, domain = match.rpartition("@")
    assert sep and local and domain  # a regex match is never degenerate
    return f"@{domain}~{_hex12(salt + match)}"


def _phone_token(match: str, salt: str = "") -> str:
    # The oracle's own token rule (reference._scrub_phone_token): the
    # prefix is the first three CODE POINTS of a `+`-led match only; a
    # domestic match's head digits are the area code, so its token is
    # the digest alone.
    if match.startswith("+"):
        return f"{match[:3]}~{_hex12(salt + match)}"
    return f"~{_hex12(salt + match)}"


# Non-ASCII zoo pieces built from codepoints (pure-ASCII source, the
# reference.py idiom): Arabic-Indic and fullwidth digit runs, and the
# o-umlaut domain char.
_ARABIC_TWELVE = "".join(chr(0x0660 + i % 10) for i in range(12))
_FULLWIDTH_EIGHT = "".join(chr(0xFF10 + i) for i in range(8))
_ARABIC_FIVE = "".join(chr(0x0665 + i) for i in range(5))
_O_UMLAUT = chr(0x00F6)

# API-key material: real-shaped synthetic keys for every family of the
# evidence-backed closed set. The tails are deterministic 62-char-alphabet
# cycles, letters-only below length 53, so no battery vector accidentally
# carries a phone or email shape (a bare in-run digit block is inert to
# both contact matchers); the interaction pins below build the composed
# shapes deliberately.
_KEY_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def _key_tail(n: int) -> str:
    return "".join(_KEY_ALPHABET[i % len(_KEY_ALPHABET)] for i in range(n))


def _key_token(prefix: str, match: str, salt: str = "") -> str:
    return f"{prefix}~{_hex12(salt + match)}"


# The AWS access-key tail: uppercase letters and digits only ([0-9A-Z] —
# the access-key ID alphabet, no lowercase anywhere in it).
_AWS_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def _aws_tail(n: int) -> str:
    return "".join(_AWS_ALPHABET[i % len(_AWS_ALPHABET)] for i in range(n))


# The documented example shape: AKIA + a 16-char access-key ID. The
# full shape is assembled at runtime (push protection scans the pushed
# blobs for the contiguous token).
_AKIA = "AKIA" "IOSFODNN7EXAMPLE"

# The Azure storage-key tail: the connection-string secret alphabet
# ([A-Za-z0-9+/=] — base64 plus the padding/trailing `=`).
_AZURE_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="


def _azure_tail(n: int) -> str:
    return "".join(_AZURE_ALPHABET[i % len(_AZURE_ALPHABET)] for i in range(n))


# PEM material: a multi-line SPAN family. The body is base64 lines (no
# separators, no `@`), so an unterminated block stays identity under the
# contact passes too — the near-miss pins below demand it.
_PEM_BODY = (
    "MIIEpAIBAAKCAQEA7b",
    "qY4sLk2MnOpQrStUvW",
    "xYz0123456789ABCD",
)


def _pem_block(words: str, body: tuple[str, ...] = _PEM_BODY, close: str = " PRIVATE KEY") -> str:
    lines = [f"-----BEGIN {words}{close}-----", *body, f"-----END {words}{close}-----"]
    return "\n".join(lines)


_RSA_PEM = _pem_block("RSA")
# The PGP label's own close: `PGP PRIVATE KEY BLOCK` before the dashes.
_PGP_PEM = _pem_block("PGP", close=" PRIVATE KEY BLOCK")
# A public key is not the family: the label grammar names PRIVATE KEY.
_PGP_PUBLIC = _pem_block("PGP", close=" PUBLIC KEY BLOCK")

# The token-prefix-to-family map for the battery vectors (one prefix
# per vector; the multi-prefix families list each of theirs).
_PREFIX_FAMILY = {
    "sk-": "openai",
    "sk-proj-": "openai",
    "sk-svcacct-": "openai",
    "sk-ant-": "anthropic",
    "AIza": "google",
    "fw-": "fireworks",
    "fw_": "fireworks",
    "ak-": "modal",
    "wk-": "modal",
    "ghp_": "github",
    "gho_": "github",
    "ghu_": "github",
    "ghs_": "github",
    "ghr_": "github",
    "glpat-": "gitlab",
    "glagent-": "gitlab",
    "glsoat-": "gitlab",
    "glrtr-": "gitlab",
    "glcbt-": "gitlab",
    "glptt-": "gitlab",
    "glimt-": "gitlab",
    "gloas-": "gitlab",
    "glft-": "gitlab",
    "gldt-": "gitlab",
    "glrt-": "gitlab",
    "glwt-": "gitlab",
    "glffct-": "gitlab",
    "_gitlab_session=": "gitlab",
    "github_pat_": "github",
    "azxdev_": "minted",
    "wd-": "minted",
    "w-": "minted",
    "wa-": "minted",
    "cn-": "minted",
    "pat": "airtable",
    "SG.": "sendgrid",
    "whsec_": "webhook_secret",
    "whsk_": "webhook_secret",
    "hf_": "huggingface",
    "gsk_": "groq",
    "npm_": "npm",
    "pypi-AgE": "pypi",
    "sk_live_": "stripe",
    "rk_test_": "stripe",
    "xoxb": "slack",
    "Bearer": "jwt",
    "AKIA": "aws",
    "ASIA": "aws",
    "A3T": "aws",
    "AROA": "aws",
    "xai-": "xai",
    "ya29.": "gcp_oauth",
    "PEM": "pem",
    "AccountKey=": "azure",
}


# A JWT exactly the shape the family grammar states: the `Bearer ` marker,
# a first segment beginning `eyJ`, and two more base64url segments
# (middle and signature, any length >= 1 each).
_JWT = (
    "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
    "dozjgNryP4J3jVmNHc0FKW3YtV9zZ2YwXqR8uT1aB5cDe"
)

# The family table as the contract states it: (whole synthetic key, the
# token's verbatim family prefix). Lengths at each family's own minimum
# or a realistic multiple: ghp_ at exactly 36, AIza at exactly 35, the
# minted shapes at their exact tails (azxdev_ 20, wd- 43, w- 32 and 43,
# wa- 32 and 43, cn- 20), github_pat_ at its 22 floor, the sk- families at
# 20-plus.
_OPENAI = "sk-" + _key_tail(48)
_KEY_VECTORS: tuple[tuple[str, str], ...] = (
    (_OPENAI, "sk-"),
    ("sk-proj-" + _key_tail(48), "sk-proj-"),
    ("sk-svcacct-" + _key_tail(48), "sk-svcacct-"),
    ("sk-ant-api03-" + _key_tail(95), "sk-ant-"),
    ("AIza" + _key_tail(35), "AIza"),
    ("fw-" + _key_tail(48), "fw-"),
    ("fw_" + _key_tail(48), "fw_"),
    ("ak-" + _key_tail(48), "ak-"),
    ("wk-" + _key_tail(48), "wk-"),
    ("ghp_" + _key_tail(36), "ghp_"),
    ("gho_" + _key_tail(36), "gho_"),
    ("ghu_" + _key_tail(36), "ghu_"),
    ("ghs_" + _key_tail(36), "ghs_"),
    ("ghr_" + _key_tail(36), "ghr_"),
    ("glpat-" + _key_tail(20), "glpat-"),
    ("glagent-" + _key_tail(20), "glagent-"),
    ("glsoat-" + _key_tail(20), "glsoat-"),
    ("glrtr-" + _key_tail(20), "glrtr-"),
    ("glcbt-" + _key_tail(20), "glcbt-"),
    ("glptt-" + _key_tail(20), "glptt-"),
    ("glimt-" + _key_tail(20), "glimt-"),
    ("gloas-" + _key_tail(20), "gloas-"),
    ("glft-" + _key_tail(20), "glft-"),
    ("gldt-" + _key_tail(20), "gldt-"),
    ("glrt-" + _key_tail(20), "glrt-"),
    ("glwt-" + _key_tail(20), "glwt-"),
    ("glffct-" + _key_tail(20), "glffct-"),
    ("_gitlab_session=" + _azure_tail(44), "_gitlab_session="),
    ("github_pat_" + _key_tail(22), "github_pat_"),
    ("azxdev_" + _key_tail(20), "azxdev_"),
    ("wd-" + _key_tail(43), "wd-"),
    ("w-" + _key_tail(43), "w-"),
    # The minted gateway bands: the guarded 32..=42 `w-` band and every
    # `wa-` width, including the 33-char issued-token example and a
    # realistic 32-char `secrets.token_urlsafe(24)`.
    ("w-" + _key_tail(32), "w-"),
    ("wa-" + _key_tail(32), "wa-"),
    ("w-AbCdEf0123456789_GhIjKlMnOpQrStUv", "w-"),
    ("wa-AbCdEf0123456789_GhIjKlMnOpQrStUv", "wa-"),
    ("wa-" + _key_tail(43), "wa-"),
    ("w-Xq7rT2pL9vB4nM8kZ1sD6fG3hJ5cW0aE", "w-"),
    ("cn-" + _key_tail(20), "cn-"),
    (_JWT, "Bearer"),
    (_AKIA, "AKIA"),
    ("ASIA" + _aws_tail(16), "ASIA"),
    ("A3T" + _aws_tail(17), "A3T"),
    ("AROA" + _aws_tail(16), "AROA"),
    ("xai-" + _key_tail(20), "xai-"),
    ("ya29." + _key_tail(20), "ya29."),
    (_RSA_PEM, "PEM"),
    (_PGP_PEM, "PEM"),
    (
        "-----BEGIN PRIVATE KEY-----\n" + "\n".join(_PEM_BODY) + "\n-----END PRIVATE KEY-----",
        "PEM",
    ),
    ("AccountKey=" + _azure_tail(44), "AccountKey="),
    # The Cennan segmented PAT beside the legacy run (one frozen pair).
    ("cn-" + _key_tail(12) + "." + _key_tail(43), "cn-"),
    # The major-service vendor grammars (one vector per row).
    ("pat" + _key_tail(14) + "." + ("0123456789abcdef" * 4), "pat"),
    ("SG." + _key_tail(22) + "." + _key_tail(43), "SG."),
    ("whsec_" + _key_tail(24), "whsec_"),
    ("whsk_" + _key_tail(24), "whsk_"),
    ("hf_" + _key_tail(20), "hf_"),
    ("gsk_" + _key_tail(20), "gsk_"),
    ("npm_" + _key_tail(36), "npm_"),
    ("pypi-AgE" + _key_tail(50), "pypi-AgE"),
    ("sk_live_" + _key_tail(24), "sk_live_"),
    ("rk_test_" + _key_tail(24), "rk_test_"),
    ("xoxb" + "-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUv", "xoxb"),
)

# The documented non-matches: one-under tails at every distinct minimum,
# the uppercase spelling, the bare prefix, the mid-token prefix (the
# boundary rule), the unmarked/lowercase/degenerate JWT spellings.
_KEY_NON_MATCHES: tuple[tuple[str, str], ...] = (
    ("sk-one-under", "sk-" + _key_tail(19)),
    ("sk-bare", "sk-"),
    ("ski-uppercase", "SKI-" + _key_tail(48)),
    ("aiza-one-under", "AIza" + _key_tail(34)),
    ("ghp-one-under", "ghp_" + _key_tail(35)),
    ("gho-one-under", "gho_" + _key_tail(35)),
    ("ghu-one-under", "ghu_" + _key_tail(35)),
    ("ghs-one-under", "ghs_" + _key_tail(35)),
    ("ghr-one-under", "ghr_" + _key_tail(35)),
    ("glpat-one-under", "glpat-" + _key_tail(19)),
    ("github-pat-one-under", "github_pat_" + _key_tail(21)),
    ("azxdev-one-under", "azxdev_" + _key_tail(19)),
    ("wd-one-under", "wd-" + _key_tail(42)),
    ("w-one-under", "w-" + _key_tail(31)),
    ("wa-one-under", "wa-" + _key_tail(31)),
    # The urlsafe guard's negatives at the newly guarded widths: kebab
    # slugs (lowercase and Title-Case), a CamelCase identifier, an ISO
    # timestamp, a mixed-case UUID, a 32-hex digest, a 43+ `wa-` slug, and
    # a left-hyphenated head all stay identity.
    ("wa-lowercase-kebab", "wa-north-west-energy-rfp-2026-annual"),
    ("w-short-lowercase-kebab", "w-2026-annual-report"),
    ("wa-titlecase-kebab", "wa-State-Department-Of-Ecology-2026"),
    ("w-titlecase-kebab", "w-Project-Alpha-Deployment-Cfg-001"),
    ("wa-camelcase", "wa-WashingtonStateDeptOfEcologyWaAb"),
    ("wa-legacy-width-kebab", "wa-north-west-energy-rfp-2026-annual-report-final"),
    ("w-iso-timestamp", "w-2026-12-13T10-20-30Z-utc-stamp-1"),
    ("wa-mixed-case-uuid", "wa-550E8400-e29B-41D4-A716-446655440000"),
    ("w-hex-digest", "w-0123456789abcdef0123456789abcdef"),
    ("wa-left-hyphenated", "foo-wa-AbCdEf0123456789_GhIjKlMnOpQrStUv"),
    ("cn-one-under", "cn-" + _key_tail(19)),
    ("fw-one-under", "fw-" + _key_tail(19)),
    ("ak-one-under", "ak-" + _key_tail(19)),
    ("wk-one-under", "wk-" + _key_tail(19)),
    ("aws-one-under", "AKIA" + _aws_tail(15)),
    ("aws-lowercase", "akia" + _aws_tail(16)),
    ("asia-one-under", "ASIA" + _aws_tail(15)),
    ("a3t-one-under", "A3T" + _aws_tail(16)),
    ("aroa-one-under", "AROA" + _aws_tail(15)),
    ("aroa-lowercase", "aroa" + _aws_tail(16)),
    ("glwt-one-under", "glwt-" + _key_tail(19)),
    ("glffct-one-under", "glffct-" + _key_tail(19)),
    ("gcp-refresh-midtoken", "x1//" + _key_tail(20)),
    ("gitlab-session-one-under", "_gitlab_session=" + _azure_tail(39)),
    ("gitlab-session-uppercase", "_GITLAB_SESSION=" + _azure_tail(44)),
    # The Google refresh-token spelling: documented exclusion — the one
    # family head that would end in an Nd digit (a phone number and a
    # refresh token in one space-bridged run would compose a phone match
    # through the token's own head; see the impl table doc).
    ("gcp-refresh-excluded", "1//" + _key_tail(20)),
    ("aws-midtoken", "x" + _AKIA),
    ("xai-one-under", "xai-" + _key_tail(19)),
    ("xai-uppercase", "XAI-" + _key_tail(20)),
    ("gcp-one-under", "ya29." + _key_tail(19)),
    ("gcp-uppercase", "YA29." + _key_tail(20)),
    ("gcp-midtoken", "xya29." + _key_tail(20)),
    ("pem-unterminated", _pem_block("RSA")[: -len("-----END RSA PRIVATE KEY-----")]),
    (
        "pem-mismatched-words",
        _pem_block("RSA").replace("-----END RSA PRIVATE KEY-----", "-----END EC PRIVATE KEY-----"),
    ),
    ("pgp-public-key-block", _PGP_PUBLIC),
    (
        "pem-lowercase",
        "-----begin rsa private key-----\n"
        + "\n".join(_PEM_BODY)
        + "\n-----end rsa private key-----",
    ),
    # ("pem-glued", "abc" + _RSA_PEM) moved to the positive pins: the
    # shared-close carve redacts a word-glued block (see
    # TestPemGluedToAPrecedingEndMarker.test_a_prose_glued_block_redacts_whole).
    (
        "pem-doubled-space",
        "-----BEGIN RSA  PRIVATE KEY-----\nMIIE\n-----END RSA  PRIVATE KEY-----",
    ),
    (
        "pem-hyphen-word",
        "-----BEGIN RSA-EC PRIVATE KEY-----\nMIIE\n-----END RSA-EC PRIVATE KEY-----",
    ),
    (
        "pem-underscore-word",
        "-----BEGIN RSA_EC PRIVATE KEY-----\nMIIE\n-----END RSA_EC PRIVATE KEY-----",
    ),
    # Split across the concatenation: the joined shape trips push
    # protection (a synthetic vector, not a secret). Slack `xox` and
    # Stripe are key families now, so their shapes are positive vectors
    # above; these are the one-under spellings of the new rows.
    ("cn-segmented-eleven", "cn-" + _key_tail(11) + "." + _key_tail(43)),
    ("cn-segmented-thirteen", "cn-" + _key_tail(13) + "." + _key_tail(43)),
    ("cn-segmented-short-secret", "cn-" + _key_tail(12) + "." + _key_tail(42)),
    ("airtable-one-under-id", "pat" + _key_tail(13) + "." + ("abcdef" * 11)),
    ("airtable-short-secret", "pat" + _key_tail(14) + "." + ("abcdef" * 8)),
    ("sendgrid-one-under-id", "SG." + _key_tail(21) + "." + _key_tail(43)),
    ("sendgrid-short-secret", "SG." + _key_tail(22) + "." + _key_tail(42)),
    ("whsec-one-under", "whsec_" + _key_tail(23)),
    ("whsk-one-under", "whsk_" + _key_tail(23)),
    ("hf-one-under", "hf_" + _key_tail(19)),
    ("gsk-one-under", "gsk_" + _key_tail(19)),
    ("npm-one-under", "npm_" + _key_tail(35)),
    ("pypi-one-under", "pypi-AgE" + _key_tail(49)),
    ("stripe-one-under", "sk_live_" + _key_tail(23)),
    # Identifier-shaped prose the alnum-only tails decline.
    ("hf-identifier", "hf_model_checkpoint_dir"),
    ("gsk-identifier", "gsk_api_key_value"),
    ("slack-no-section", "xoxb-abc"),
    ("bare-b64-secret-excluded", "MIIEpAIBAAKCAQEA7bqY4sLk2MnOpQrStUvWxYz0123456789ABCD"),
    ("azure-without-marker-excluded", _azure_tail(44)),
    ("azure-one-under", "AccountKey=" + _azure_tail(39)),
    ("azure-lowercase-k", "Accountkey=" + _azure_tail(44)),
    ("azure-midtoken", "xAccountKey=" + _azure_tail(40)),
    ("midtoken-prefix", "xak-" + _key_tail(48)),
    ("bare-eyJ-cursor", _JWT[len("Bearer ") :]),
    ("jwt-two-segments", "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.c2ln"),
    ("jwt-degenerate-first-segment", "Bearer eyJ.a.b.c"),
    ("jwt-empty-middle-segment", "Bearer eyJhbGciOiJIUzI1Ni..dozjgNryP4J3"),
)


class TestEmailZoo:
    def test_the_canonical_rejection_excerpt(self) -> None:
        """The shape the function exists for: an upstream rejection echoing
        a candidate's address and number into telemetry retention."""
        text = "unknown candidate fungai.chetima@example.com called from +14155552671 twice"
        assert scrub_pii(text, salt="") == (
            "unknown candidate "
            f"{_email_token('fungai.chetima@example.com')} "
            f"called from {_phone_token('+14155552671')} twice"
        )

    def test_plus_addressing_is_local_part_material(self) -> None:
        # "+" is local-part class material: every plus-addressed spelling
        # matches whole, the tag included — multiple tags, a trailing "+",
        # and the bare-"+" local edge.
        assert scrub_pii("ada+tag@azx.io", salt="") == _email_token("ada+tag@azx.io")
        assert scrub_pii("a+b+c@x.co", salt="") == _email_token("a+b+c@x.co")
        assert scrub_pii("foo+@x.co", salt="") == _email_token("foo+@x.co")
        assert scrub_pii("+@x.co", salt="") == _email_token("+@x.co")

    def test_trailing_punctuation_is_not_consumed(self) -> None:
        # The domain split backtracks to the largest dot with a two-letter
        # tail, so a trailing period/digit survives the match.
        assert scrub_pii("a@b.co.", salt="") == f"{_email_token('a@b.co')}."
        assert scrub_pii("a@b.co9", salt="") == f"{_email_token('a@b.co')}9"
        assert scrub_pii("a@b.co.uk", salt="") == _email_token("a@b.co.uk")

    def test_a_one_letter_tld_never_matches(self) -> None:
        # "d" is one letter short of [A-Za-z]{2,}: no split exists, and the
        # whole address survives (the documented non-match, pinned).
        assert scrub_pii("a@b.c.d", salt="") == "a@b.c.d"

    def test_degenerate_domain_dots_are_kept_verbatim(self) -> None:
        # The domain run class includes '.', so ".b.co" and "b..co" are
        # domains in their own right, echoed in the token as matched.
        assert scrub_pii("a@.b.co", salt="") == _email_token("a@.b.co")
        assert scrub_pii("a@b..co", salt="") == _email_token("a@b..co")

    def test_uppercase_is_matched_and_preserved(self) -> None:
        assert scrub_pii("A@B.CO", salt="") == _email_token("A@B.CO")

    def test_local_part_class_edges(self) -> None:
        # % _ . + - are all local-part material; the whole address is eaten.
        assert scrub_pii("a%b@x.co", salt="") == _email_token("a%b@x.co")
        assert scrub_pii("a_b@x.co", salt="") == _email_token("a_b@x.co")
        assert scrub_pii("xxa@b.co", salt="") == _email_token("xxa@b.co")

    def test_a_non_local_char_splits_the_match(self) -> None:
        # "!" is not in the local class: the match starts at "b", and the
        # "a!" prefix survives — the source's documented permissiveness
        # trade-off (over-matching costs a token; under-matching leaks).
        assert scrub_pii("a!b@x.co", salt="") == f"a!{_email_token('b@x.co')}"

    def test_only_the_second_at_can_match(self) -> None:
        # The first "@" has no dot in its domain run ("b" stops at "@"), so
        # the match starts at "b" and "a@" survives.
        assert scrub_pii("a@b@c.co", salt="") == f"a@{_email_token('b@c.co')}"

    def test_a_resume_digit_becomes_the_next_local_part(self) -> None:
        # The first match ends before "9"; scanning resumes there and the
        # digit is a local part for the second match.
        assert scrub_pii("a@b.co9@x.yz", salt="") == (
            f"{_email_token('a@b.co')}{_email_token('9@x.yz')}"
        )

    def test_urls_mailto_and_code_spans_get_no_special_treatment(self) -> None:
        assert scrub_pii("https://user@x.io/path", salt="") == (
            f"https://{_email_token('user@x.io')}/path"
        )
        assert scrub_pii("mailto:a@b.co", salt="") == f"mailto:{_email_token('a@b.co')}"
        assert scrub_pii("see `a@b.co` in code", salt="") == (
            f"see `{_email_token('a@b.co')}` in code"
        )

    def test_non_ascii_domains_never_match(self) -> None:
        # Every email class is ASCII: a non-ASCII domain char breaks the
        # run and the address survives (the documented non-match).
        assert scrub_pii("a@b.c" + _O_UMLAUT, salt="") == "a@b.c" + _O_UMLAUT
        assert scrub_pii("a@" + _O_UMLAUT + ".co", salt="") == "a@" + _O_UMLAUT + ".co"

    def test_rfc_quoted_locals_leak_whole(self) -> None:
        # RFC quoted-string locals ("..."@domain, with @ inside the quotes)
        # are NOT fragment-matches: `"` is outside the local class, and the
        # quote before the real `@` blocks the match, so the whole address
        # survives. No grammar widening (parity): canonicalize (strip RFC
        # quotes / split display-names) before scrubbing if quoted locals
        # are in threat.
        for text in ('"user@name"@example.com', '"a@b"@x.co'):
            assert scrub_pii(text, salt="") is text

    def test_ip_literal_and_dotted_quad_domains_leak_whole(self) -> None:
        # `user@[192.168.1.1]` (the `[` breaks the domain run) and
        # `user@192.168.1.1` (the trailing quad has no two-letter tail)
        # never match, so the whole address survives. Canonicalize
        # (idna-to-punycode / IP-literal normalization) before scrubbing
        # if these spellings are in threat; no grammar widening (parity).
        for text in ("user@[192.168.1.1]", "user@192.168.1.1"):
            assert scrub_pii(text, salt="") is text

    def test_long_fields_are_matched_whole(self) -> None:
        # No length cap anywhere in the grammar: a maximal local part and
        # a multi-label domain are one match, and the token's domain field
        # carries the whole domain as matched.
        match = f"{'ada.' * 32}@example.co.uk"
        assert scrub_pii(match, salt="") == _email_token(match)

    def test_email_shaped_text_inside_a_phone_match_is_eaten_by_the_email_pass(self) -> None:
        # The email substitution runs first: "8901ada" is a local part, so
        # the phone match ends at "557" and the two tokens stay separated
        # by the surviving space (the phone match ends at a digit, never
        # at the separator or the token that follows).
        assert scrub_pii("+1 415 557 8901ada@x.co", salt="") == (
            f"{_phone_token('+1 415 557')} {_email_token('8901ada@x.co')}"
        )


class TestPhoneZoo:
    def test_compact_e164(self) -> None:
        # The prefix is the first three code points: "+14" here.
        assert scrub_pii("+14155552671", salt="") == _phone_token("+14155552671")

    def test_domestic_spellings_and_the_space_in_the_prefix(self) -> None:
        # "+1 (415) 555-2671" and "+1 415 555 2671" both match; their
        # prefixes are "+1 " — the third code point is the space.
        assert scrub_pii("+1 (415) 555-2671", salt="") == _phone_token("+1 (415) 555-2671")
        assert scrub_pii("+1 415 555 2671", salt="") == _phone_token("+1 415 555 2671")
        assert scrub_pii("+1 415 555 2671x", salt="") == f"{_phone_token('+1 415 555 2671')}x"

    def test_the_plus_anchoring_spares_bare_digit_runs(self) -> None:
        text = "read 4096 bytes across 3 pages in 1200 ms"
        assert scrub_pii(text, salt="") is text

    def test_a_separator_right_after_the_plus_never_matches(self) -> None:
        # \d must follow the "+": "+ (415)..." and "+1-555-" both fail.
        assert scrub_pii("+ (415) 555-2671", salt="") == "+ (415) 555-2671"
        assert scrub_pii("+1-555-", salt="") == "+1-555-"

    def test_the_minimum_is_eight_digits(self) -> None:
        assert scrub_pii("+1234567", salt="") == "+1234567"
        assert scrub_pii("+12345678", salt="") == _phone_token("+12345678")
        # A leading zero is a \d like any other.
        assert scrub_pii("+004155552671", salt="") == _phone_token("+004155552671")

    def test_a_second_plus_starts_the_real_match(self) -> None:
        # "+" is not in the separator class: the first attempt dies at the
        # class run, the second "+4155552671" is the match, and "+1"
        # survives.
        assert scrub_pii("+1+4155552671", salt="") == f"+1{_phone_token('+4155552671')}"

    def test_two_numbers_split_by_one_space_are_one_match(self) -> None:
        # The space is a class char: the run spans both numbers, and one
        # token covers the pair (the digest is of the whole run).
        match = "+4712345678 1234567890"
        assert scrub_pii(match, salt="") == _phone_token(match)

    def test_a_tilde_breaks_the_run(self) -> None:
        # "~" is not a class char (and not a \d): the match ends at "8",
        # and the literal digit run after the tilde survives.
        assert scrub_pii("+12345678~1234567890", salt="") == (
            f"{_phone_token('+12345678')}~1234567890"
        )

    def test_the_final_digit_backtrack_leaves_trailing_separators(self) -> None:
        # The match ends at the LAST digit in the run: the trailing space
        # and the comma survive around it.
        assert scrub_pii("call +1 (415) 555-2671 , ok", salt="") == (
            f"call {_phone_token('+1 (415) 555-2671')} , ok"
        )

    def test_two_numbers_separated_by_a_comma_both_match(self) -> None:
        text = "+1 415 555 2671, +1 415 555 2672"
        assert scrub_pii(text, salt="") == (
            f"{_phone_token('+1 415 555 2671')}, {_phone_token('+1 415 555 2672')}"
        )

    def test_unicode_nd_digits_match_and_set_a_multibyte_prefix(self) -> None:
        # The digit class is the Python-regex sense: every Unicode Nd
        # decimal digit. The prefix is the first three CODE POINTS, so a
        # non-ASCII digit run carries its own spelling into the token.
        arabic = "+" + _ARABIC_TWELVE
        assert scrub_pii(arabic, salt="") == f"+{chr(0x0660)}{chr(0x0661)}~{_hex12(arabic)}"
        fullwidth = "+" + _FULLWIDTH_EIGHT
        assert scrub_pii(fullwidth, salt="") == (f"+{chr(0xFF10)}{chr(0xFF11)}~{_hex12(fullwidth)}")
        mixed = "+1234" + _ARABIC_FIVE  # ASCII and Arabic-Indic in one run
        assert scrub_pii(mixed, salt="") == f"+12~{_hex12(mixed)}"

    def test_non_nd_numerics_do_not_match(self) -> None:
        # Superscript two is No (not Nd): the class run dies at it, and a
        # fullwidth "+" is not the literal "+" either.
        assert scrub_pii("+12" + chr(0x00B2) + "45678", salt="") == "+12" + chr(0x00B2) + "45678"
        assert scrub_pii(chr(0xFF0B) + "12345678", salt="") == chr(0xFF0B) + "12345678"

    def test_a_phone_shaped_local_part_is_eaten_by_the_email_pass(self) -> None:
        # The email rule runs first and its local class contains "+":
        # "user+14155552671" is one local part, nothing remains for the
        # phone rule to fire on.
        assert scrub_pii("user+14155552671@example.com", salt="") == (
            _email_token("user+14155552671@example.com")
        )


class TestRulesContract:
    def test_none_is_the_default_rules_in_the_canonical_order(self) -> None:
        # keys FIRST (a key's tail can spell a domestic phone run, its
        # local part an email), then email, then phone over its result.
        text = "a@b.co +14155552671"
        assert scrub_pii(text) == scrub_pii(text, ["api_keys", "contact_email", "contact_phone"])
        # ...and the order the caller lists them in is irrelevant.
        assert scrub_pii(text, ["contact_phone", "contact_email", "api_keys"]) == scrub_pii(text)

    def test_empty_rules_is_the_identity_object(self) -> None:
        text = "a@b.co +14155552671"
        assert scrub_pii(text, []) is text

    def test_a_tuple_is_accepted_like_a_list(self) -> None:
        assert scrub_pii("a@b.co", ("contact_email",), salt="") == _email_token("a@b.co")

    def test_duplicates_dedupe(self) -> None:
        assert scrub_pii("a@b.co", ["contact_email", "contact_email"], salt="") == (
            _email_token("a@b.co")
        )

    def test_unknown_names_name_the_accepted_set(self) -> None:
        # The value's quoting is Rust's Debug rendering, the same spelling
        # the errors=/byteorder= closed-set messages ship; the accepted set
        # is `PII_RULES_ALL`'s spelling, so the message can never drift
        # from the names that actually parse.
        with pytest.raises(ValueError) as exc:
            scrub_pii("a@b.co", ["emails"])
        assert str(exc.value) == (
            "rules must be one of ('api_keys', 'contact_email', 'iban', "
            "'credit_card', 'us_ssn', 'ipv4', 'contact_phone'), not \"emails\""
        )

    def test_a_valid_name_plus_an_unknown_one_still_raises(self) -> None:
        with pytest.raises(ValueError, match="contact_phone"):
            scrub_pii("a@b.co", ["api_keys", "ssn"])

    def test_a_bare_string_is_not_a_rules_sequence(self) -> None:
        # pyo3's sequence extraction refuses a str (it would iterate
        # characters), so the Sequence[...] spelling means list or tuple
        # and a bare string is a TypeError — the boundary on the accepted
        # side of the set, pinned.
        with pytest.raises(TypeError):
            scrub_pii("a@b.co", "contact_email")

    def test_non_sequence_rules_arguments_are_type_errors(self) -> None:
        with pytest.raises(TypeError):
            scrub_pii("a@b.co", 42)
        with pytest.raises(TypeError):
            scrub_pii("a@b.co", {"contact_email"})

    def test_phone_only_leaves_email_text_alone(self) -> None:
        assert scrub_pii("+1 415 557 8901ada@x.co", ["contact_phone"], salt="") == (
            f"{_phone_token('+1 415 557 8901')}ada@x.co"
        )

    def test_email_only_leaves_phone_text_alone(self) -> None:
        assert scrub_pii("+1 415 557 8901ada@x.co", ["contact_email"], salt="") == (
            f"+1 415 557 {_email_token('8901ada@x.co')}"
        )


class TestSaltContract:
    def test_default_salt_is_the_documented_constant(self) -> None:
        # The literal is pinned here in full: the default is a fixed,
        # non-secret domain-separation tag, frozen because changing it
        # would silently change every deployment's token values.
        token = scrub_pii("a@b.co +14155552671")
        assert token == (
            f"@b.co~{_hex12('tors/scrub_pii/v1' + 'a@b.co')} "
            f"+14~{_hex12('tors/scrub_pii/v1' + '+14155552671')}"
        )

    def test_empty_salt_is_the_unsalted_digest(self) -> None:
        # salt="" is the migration lane: byte-identical token values with
        # an unsalted upstream scrubber (the source chain's own digest).
        token = scrub_pii("a@b.co +14155552671", salt="")
        assert token == f"@b.co~{_hex12('a@b.co')} +14~{_hex12('+14155552671')}"

    def test_same_input_and_salt_agree_across_calls(self) -> None:
        assert scrub_pii("a@b.co", salt="secret") == scrub_pii("a@b.co", salt="secret")

    def test_different_salts_change_only_the_digest_field(self) -> None:
        one = scrub_pii("a@b.co +1 (415) 555-2671", salt="one")
        two = scrub_pii("a@b.co +1 (415) 555-2671", salt="two")
        assert one != two

        # The kept-context fields are salt-independent: drop the 12 digest
        # chars after every "~" (each tilde introduces exactly one digest)
        # and the two outputs agree exactly — same domain, same dialling
        # prefix, the space inside "+1 " included.
        def strip_digests(out: str) -> str:
            stripped = ""
            while (cut := out.find("~")) >= 0:
                stripped += out[: cut + 1]
                out = out[cut + 13 :]
            return stripped + out

        assert strip_digests(one) == strip_digests(two) == "@b.co~ +1 ~"

    def test_a_salt_is_utf8_material_like_the_text(self) -> None:
        salt = "üñí/v1"
        assert scrub_pii("a@b.co", salt=salt) == f"@b.co~{_hex12(salt + 'a@b.co')}"

    def test_the_salt_applies_to_both_rules(self) -> None:
        salt = "call-site"
        assert scrub_pii("a@b.co +14155552671", salt=salt) == (
            f"@b.co~{_hex12(salt + 'a@b.co')} +14~{_hex12(salt + '+14155552671')}"
        )


class TestIdentityContract:
    def test_no_match_returns_the_original_object(self) -> None:
        text = "read 4096 bytes across 3 pages in 1200 ms"
        assert scrub_pii(text) is text

    def test_empty_text_is_the_identity_object(self) -> None:
        empty = ""
        assert scrub_pii(empty) is empty

    def test_the_documented_non_matches_are_all_identity(self) -> None:
        for text in (
            "a@b.c.d",
            "a@" + _O_UMLAUT + ".co",
            "+ (415) 555-2671",
            "+1234567",
            "not-an-address",
        ):
            assert scrub_pii(text, salt="") is text

    def test_identity_holds_for_subset_rules_too(self) -> None:
        text = "+14155552671"
        assert scrub_pii(text, ["contact_email"], salt="") is text


class TestTokenShape:
    @pytest.mark.parametrize(
        "text", ["a@b.co", "ada+tag@azx.io", "+14155552671", "+1 (415) 555-2671"]
    )
    def test_every_tilde_introduces_twelve_lowercase_hex(self, text: str) -> None:
        out = scrub_pii(text, salt="")
        fields = out.split("~")
        assert len(fields) == 2
        digest = fields[1]
        assert len(digest) == 12
        assert all(c in "0123456789abcdef" for c in digest)

    def test_email_tokens_lead_with_the_domain_at(self) -> None:
        assert scrub_pii("a@b.co", salt="").startswith("@b.co~")

    def test_phone_tokens_lead_with_the_dialling_prefix(self) -> None:
        assert scrub_pii("+4712345678", salt="").startswith("+47~")
        assert scrub_pii("+1 (415) 555-2671", salt="").startswith("+1 ~")

    def test_the_original_match_does_not_survive_its_token(self) -> None:
        for text, match in (
            ("a@b.co", "a@b.co"),
            ("+14155552671", "+14155552671"),
            ("+1 (415) 555-2671", "4155552671"),
        ):
            assert match not in scrub_pii(text, salt="")


class TestIdempotence:
    def test_zoo_outputs_are_fixed_points(self) -> None:
        # An output re-fires only where an email token is immediately
        # followed by @-shaped text; the zoo's compositions (contacts
        # joined by separators, in both orders) never place an `@` right
        # after a match, so every one of these outputs is a fixed point.
        zoo = [
            f"{email}{sep}{phone}" for email in EMAILS for phone in PHONES for sep in SEPARATORS
        ] + [f"{phone}{sep}{email}" for email in EMAILS for phone in PHONES for sep in SEPARATORS]
        for text in zoo:
            once = scrub_pii(text, salt="")
            assert scrub_pii(once, salt="") == once, text

    def test_adjacent_email_matches_re_fire_once_then_converge(self) -> None:
        # The re-fire corner, first shape, pinned literally: adjacent
        # email matches ("a@b.co" ends where "9@x.yz" begins) produce
        # back-to-back tokens, and the second pass re-fires on the
        # boundary — the first token's digest hex is a local part for a
        # fresh match of the second token's domain. Pass three is a
        # fixed point.
        text = "a@b.co9@x.yz"
        once = scrub_pii(text, salt="")
        assert once == f"{_email_token('a@b.co')}{_email_token('9@x.yz')}"
        twice = scrub_pii(once, salt="")
        assert twice == (f"@b.co~@x.yz~{_hex12(_hex12('a@b.co') + '@x.yz')}~{_hex12('9@x.yz')}")
        assert scrub_pii(twice, salt="") is twice

    def test_a_match_followed_by_an_unmatched_at_run_re_fires_once(self) -> None:
        # The corner's second shape: "x@b.co" consumed the local-part
        # material before the second "@", so "@w.vu" never matched on
        # its own — but the token's digest hex is local-part material,
        # and pass two fires on [hex + "@w.vu"] once, then holds.
        text = "x@b.co@w.vu"
        once = scrub_pii(text, salt="")
        assert once == f"{_email_token('x@b.co')}@w.vu"
        hex1 = _hex12("x@b.co")
        twice = scrub_pii(once, salt="")
        assert twice == f"@b.co~@w.vu~{_hex12(hex1 + '@w.vu')}"
        assert scrub_pii(twice, salt="") is twice

    def test_an_invalid_at_run_after_a_match_is_not_the_corner(self) -> None:
        # "d4.e5" has a one-letter TLD: the second `@`-run cannot match
        # in pass two either, so the output is a fixed point.
        text = "x1@b2.co3@d4.e5"
        once = scrub_pii(text, salt="")
        assert once == _email_token("x1@b2.co") + "3@d4.e5"
        assert scrub_pii(once, salt="") is once

    def test_tokens_are_individually_fixed_points(self) -> None:
        for token in (
            _email_token("a@b.co"),
            _phone_token("+14155552671"),
            _phone_token("+1 (415) 555-2671"),
            _phone_token("+4712345678"),
        ):
            assert scrub_pii(token, salt="") is token

    def test_phone_only_is_strictly_idempotent(self) -> None:
        # Phone tokens can never re-fire the phone rule (the "~" breaks
        # every digit run three code points in), and no email pass runs
        # to create the re-fire corner.
        for text in (
            "+14155552671 +14155552672",
            "+1 415 555 2671, +44 20 7946 0958",
            "+4712345678 1234567890",
            "a@b.co9@x.yz +14155552671",
            "x@b.co@w.vu +14155552671",
        ):
            once = scrub_pii(text, ["contact_phone"], salt="")
            assert scrub_pii(once, ["contact_phone"], salt="") is once

    @given(
        pieces=st.lists(
            st.sampled_from(
                list(EMAILS)
                + list(PHONES)
                + ["9", "a", "@", ".", "~", "+", " ", "(", ")", "-", ","]
            ),
            max_size=25,
        )
    )
    @settings(max_examples=300)
    def test_scrubbing_twice_always_converges(self, pieces: list[str]) -> None:
        text = "".join(pieces)
        once = scrub_pii(text, salt="")
        twice = scrub_pii(once, salt="")
        assert scrub_pii(twice, salt="") == twice


class TestArgumentBoundary:
    def test_lone_surrogates_are_neutralized_not_refused(self) -> None:
        # A Python str may hold lone surrogates: the scrub is total over them
        # and returns valid UTF-8 with one U+FFFD per surrogate, at the same
        # character index (an adjacent high+low pair stays two characters).
        text = "a\ud800b"
        assert scrub_pii(text) == "a\ufffdb"
        assert scrub_pii("a\ud800\udc00b") == "a\ufffd\ufffdb"
        assert scrub_pii(text) is not text

    def test_surrogates_are_total_even_when_no_rule_could_match(self) -> None:
        assert scrub_pii("a\ud800b@x.co", []) == "a\ufffdb@x.co"

    def test_a_match_around_a_surrogate_keeps_its_own_span(self) -> None:
        # The email to the right of the surrogate still scrubs, and the
        # replacement stays at its own index (no class contains it).
        scrubbed = scrub_pii("a\ud800b@x.co", salt="")
        assert scrubbed.startswith("a\ufffd@x.co~")
        assert scrubbed.encode("utf-8")

    def test_surrogates_are_total_for_subset_rules_too(self) -> None:
        assert scrub_pii("a\ud800b", ["contact_phone"]) == "a\ufffdb"

    def test_a_surrogate_in_the_salt_is_refused(self) -> None:
        with pytest.raises(UnicodeEncodeError):
            scrub_pii("a@b.co", salt="\udcff")

    def test_non_str_arguments_are_type_errors(self) -> None:
        # The str-in/str-out boundary: bytes text and a non-str salt are
        # TypeErrors, the same shape every str-in function here documents.
        with pytest.raises(TypeError):
            scrub_pii(b"a@b.co")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            scrub_pii("a@b.co", salt=42)  # type: ignore[arg-type]


class TestDomesticPhoneZoo:
    """The domestic matcher: the extension past the source's ``+``-anchored
    grammar (the source leaves every un-plussed digit run untouched; tors
    scrubs the NANP shapes, maintainer-directed). The discipline rules that
    keep it safe are pinned here with the same literal thoroughness as the
    source port: the separator requirement (a separator strictly between
    the first and last digit, so a bare digit run is an id even at exactly
    ten digits — an absorbed leading separator does not count — and the
    requirement is what keeps a token's own
    digest hex unmatchable, so phone-only stays strictly idempotent), the
    full-run width rule (no partial match inside a longer run), and the
    ``+``-territory rule (a run behind a ``+`` is international-only, never
    a domestic fallback)."""

    def test_every_separator_spelling_matches(self) -> None:
        for matched in [
            "(415) 555-2671",
            "415-555-2671",
            "415.555.2671",
            "415 555 2671",
            "1-415-555-2671",
            "1 (415) 555-2671",
            "1 415 555 2671",
            "1415 555 2671",
        ]:
            assert scrub_pii(matched, ["contact_phone"], salt="") == _phone_token(matched)

    def test_leading_spaces_are_skipped_and_trailing_separators_spared(self) -> None:
        assert (
            scrub_pii("call 415-555-2671 ok", ["contact_phone"], salt="")
            == f"call {_phone_token('415-555-2671')} ok"
        )
        # A leading structural separator is part of the spelling.
        assert (
            scrub_pii("x -415-555-2671 , ok", ["contact_phone"], salt="")
            == f"x {_phone_token('-415-555-2671')} , ok"
        )
        # Extensions survive past the last digit, same as international.
        assert (
            scrub_pii("415-555-2671 x1234", ["contact_phone"], salt="")
            == f"{_phone_token('415-555-2671')} x1234"
        )

    def test_bare_digit_runs_never_match_even_at_ten_or_eleven(self) -> None:
        # The documented cut: an unseparated digit run is an order number
        # or id; the + form is the scrubbed spelling of the same digits.
        for text in [
            "4155552671",
            "14155552671",
            "ref 4155552671 x",
            "id 4155552671 ",
            "order 1234567890 closed",
        ]:
            assert scrub_pii(text, ["contact_phone"], salt="") == text

    def test_bare_ids_behind_a_leading_separator_stay_untouched(self) -> None:
        # A leading structural separator is absorbed into a real match's
        # span, but it is not a separator BETWEEN digits: the same bare
        # ten- or eleven-digit run behind `-`, `.`, `(`, or `)` is still
        # an id, the scrub is the borrowed identity, and the report is
        # empty.
        for text in [
            "order-1234567890",
            "backup-1700000000.tar.gz",
            "v.1234567890",
            "(1234567890)",
            "order-11234567890",
            "order-1234567890 -9876543210",
        ]:
            out = scrub_pii(text, ["contact_phone"], salt="")
            assert out == text
            assert out is text
            report = scrub_pii_report(text, ["contact_phone"], salt="")
            assert report["text"] == text
            assert report["spans"] == []

    def test_leading_separator_spellings_match_around_internal_separators(self) -> None:
        # The controls the narrower probe must not disturb: an absorbed
        # leading separator plus a separator between digits is a phone,
        # and an unspaced extension still survives past the last digit.
        for text, matched in [
            ("(415)5551234", "(415)5551234"),
            ("x -415-555-2671", "-415-555-2671"),
            ("tel:555-123-4567", "555-123-4567"),
            ("phone=555-123-4567", "555-123-4567"),
            ("call555-123-4567", "555-123-4567"),
        ]:
            assert scrub_pii(text, ["contact_phone"], salt="") == text.replace(
                matched, _phone_token(matched), 1
            )
        for text, expected in [
            ("555-123-4567x100", f"{_phone_token('555-123-4567')}x100"),
            ("555-123-4567ext100", f"{_phone_token('555-123-4567')}ext100"),
        ]:
            assert scrub_pii(text, ["contact_phone"], salt="") == expected

    def test_a_bare_id_bridged_to_a_real_number_lets_only_the_number_scrub(self) -> None:
        text = "order-1234567890 555-123-4567"
        out = scrub_pii(text, ["contact_phone"], salt="")
        assert out == f"order-1234567890 {_phone_token('555-123-4567')}"
        assert scrub_pii(out, ["contact_phone"], salt="") == out

    def test_the_width_rule_rejects_short_long_and_wrong_leading_digits(self) -> None:
        for text in [
            "415-555-267",  # nine
            "415-555-267123",  # twelve: an id
            "415-555-2671-555-123-4567",  # twenty in ONE run: an id
            "915-555-26712",  # eleven, not led by ASCII '1'
        ]:
            assert scrub_pii(text, ["contact_phone"], salt="") == text
        # The NANP trunk prefix is an ASCII artifact: an eleven-digit Nd
        # run led by the Arabic-Indic ONE is not the shape.
        arabic_eleven = (
            "\U00000661\U00000661\U00000665 \U00000665\U00000665\U00000665"
            " \U00000662\U00000666\U00000667\U00000661\U00000662"
        )
        assert scrub_pii(arabic_eleven, ["contact_phone"], salt="") == arabic_eleven

    def test_unicode_nd_digits_spell_domestic_numbers(self) -> None:
        arabic = (
            "\U00000664\U00000661\U00000665 \U00000665\U00000665\U00000665"
            " \U00000662\U00000666\U00000667\U00000661"
        )
        assert scrub_pii(arabic, ["contact_phone"], salt="") == _phone_token(arabic)

    def test_a_plus_before_a_run_is_international_territory(self) -> None:
        # Ten digits behind a + is the INTERNATIONAL match; a separator
        # right after the +, or a run too short for the {6,} middle, is
        # the source's own documented non-match — never a domestic
        # fallback. The middle counts separators, so the long
        # seven-digit spelling matches while the short one never does.
        assert scrub_pii("+415-555-2671", ["contact_phone"], salt="") == _phone_token(
            "+415-555-2671"
        )
        assert (
            scrub_pii("ring +1 415 555 now", ["contact_phone"], salt="")
            == f"ring {_phone_token('+1 415 555')} now"
        )
        assert scrub_pii("+1415555", ["contact_phone"], salt="") == "+1415555"
        assert scrub_pii("+ (415) 555-2671", ["contact_phone"], salt="") == "+ (415) 555-2671"
        assert scrub_pii("+415-555", ["contact_phone"], salt="") == "+415-555"

    def test_two_domestic_matches_with_a_break_both_scrub(self) -> None:
        assert (
            scrub_pii("415-555-2671, 415-555-2672", ["contact_phone"], salt="")
            == f"{_phone_token('415-555-2671')}, {_phone_token('415-555-2672')}"
        )

    def test_space_bridged_domestic_pairs_both_scrub(self) -> None:
        # The width cut's group re-scan (the leak fix): a maximal run
        # wider than the NANP shapes spent WHOLE leaked every number it
        # bridged -- the space is a phone-class char, so two numbers
        # joined by one are one 20-digit run to the single-run width
        # test. The re-scan cuts the groups the domestic grammar
        # accepts: each number tokens with its OWN GROUP's digest (the
        # paren spelling's group span carries the parens, so its digest
        # differs from the bare digits'), and the first group's digest
        # equals the lone number's.
        for text, groups in [
            ("415-555-2671 415-555-2672", ("415-555-2671", "415-555-2672")),
            ("(415) 555-2671 (415) 555-2672", ("(415) 555-2671", "(415) 555-2672")),
            ("call 415-555-2671 415-555-2672 now", ("415-555-2671", "415-555-2672")),
        ]:
            out = scrub_pii(text, ["contact_phone"], salt="")
            for group in groups:
                assert _phone_token(group) in out, (text, group)
            for group in groups:
                assert group not in out, (text, group)
        assert scrub_pii(
            "415-555-2671 415-555-2672", ["contact_phone"], salt=""
        ) == f"{_phone_token('415-555-2671')} {_phone_token('415-555-2672')}"
        assert scrub_pii(
            "call 415-555-2671 415-555-2672 now", ["contact_phone"], salt=""
        ) == (
            f"call {_phone_token('415-555-2671')} {_phone_token('415-555-2672')} now"
        )

    def test_the_group_recut_near_miss_neighbors_stay_out(self) -> None:
        # The re-scan's false-positive guards: a 4-digit credit-card
        # group's count passes through ten only INSIDE a digit run (a
        # cut never fires mid-spelling), a dash-chained id overshoots
        # between dashes (the cut is SPACE-only and unspaced overshoot
        # advances past the whole token), and a bare 10-digit group has
        # no separator to offer -- all stay out; the bare id or
        # dash-chained id next to a real number stays out while only the
        # real number scrubs.
        for text in [
            "4111 1111 1111 1111",
            "415-555-2671-555-123-4567",
            "415-555-2671-1-234-567-8901",
            "123456789012-415-555-2671",
            "1234 5678 9012",
            "123 456 789 012",
            "1 234 567 89012",
        ]:
            assert scrub_pii(text, ["contact_phone"], salt="") == text
        assert scrub_pii("9876543210 415-555-2671", ["contact_phone"], salt="") == (
            f"9876543210 {_phone_token('415-555-2671')}"
        )
        assert (
            scrub_pii("415-555-2671-91 415-555-2672", ["contact_phone"], salt="")
            == f"415-555-2671-91 {_phone_token('415-555-2672')}"
        )

    @pytest.mark.parametrize(
        ("text", "prefix", "matched"),
        [
            ("12 415 555 2671", "12 ", "415 555 2671"),
            ("12 (415) 555-2671", "12 ", "(415) 555-2671"),
            ("2 415 555 2671", "2 ", "415 555 2671"),
            ("2026 (415) 555-2671", "2026 ", "(415) 555-2671"),
            ("1 1 415 555 2671", "1 ", "1 415 555 2671"),
        ],
    )
    def test_short_prefix_before_space_separated_domestic_phone_scrubs_phone(
        self, text: str, prefix: str, matched: str
    ) -> None:
        assert (
            scrub_pii(text, ["contact_phone"], salt="")
            == f"{prefix}{_phone_token(matched)}"
        )

    @pytest.mark.parametrize(
        "match",
        [
            "415-555-2671",
            "(415) 555-2671",
            "415.555.2671",
            "415 555 2671",
            "1-415-555-2671",
            "1 (415) 555-2671",
        ],
    )
    def test_domestic_token_is_digest_alone_without_area_code_leak(
        self, match: str
    ) -> None:
        out = scrub_pii(f"call {match} now", ["contact_phone"])
        expected = f"call {_scrub_phone_token(match, SCRUB_PII_DEFAULT_SALT)} now"
        assert out == expected
        assert not re.search(r"\d+~", out), out
        assert scrub_pii(out, ["contact_phone"]) == out
        assert scrub_pii_report(f"call {match} now", ["contact_phone"])["text"] == out

    def test_domestic_leading_spaces_skipped_and_extension_preserved(self) -> None:
        out = scrub_pii("call   415-555-2671 x1234", ["contact_phone"])
        expected = (
            f"call   {_scrub_phone_token('415-555-2671', SCRUB_PII_DEFAULT_SALT)} x1234"
        )
        assert out == expected

    def test_domestic_absorbed_leading_paren_never_leaks_digits(self) -> None:
        out = scrub_pii("call (415) 555-2671", ["contact_phone"])
        assert (
            out == f"call {_scrub_phone_token('(415) 555-2671', SCRUB_PII_DEFAULT_SALT)}"
        )
        assert not re.search(r"\d+~", out)

    def test_domestic_unicode_nd_digits_get_prefixless_token(self) -> None:
        arabic = "\u0664\u0661\u0665-\u0665\u0665\u0665-\u0662\u0666\u0667\u0661"
        out = scrub_pii(f"call {arabic} now", ["contact_phone"])
        assert not re.search(r"\d+~", out), out
        assert out.startswith("call ~"), out

    @pytest.mark.parametrize(
        "number",
        [
            "+14155552671",
            "+1 (415) 555-2671",
            "+1 415 555 2671",
            "+4712345678",
            "+44 20 7946 0958",
        ],
    )
    def test_international_tokens_keep_dialling_prefix_without_bare_digits(
        self, number: str
    ) -> None:
        out = scrub_pii(f"ring {number} twice", ["contact_phone"])
        assert out == reference_scrub_pii(f"ring {number} twice", ["contact_phone"])
        assert out.startswith(f"ring {number[:3]}~"), out
        assert not re.search(r"(?<![\d+])\d+~", out), (number, out)

    def test_an_email_token_domain_that_spells_a_number_is_re_tokenized(self) -> None:
        # The documented over-redaction corner: the email pass tokens the
        # whole address, then the phone pass re-tokens the domestic shape
        # the DOMAIN spelled (the dot between the digit groups is the
        # separator that makes it matchable). Safe direction; converges.
        matched = "user@555.1234567.co"
        once = scrub_pii(matched, salt="")
        # The re-tokenized digit half keeps no prefix either: the digest
        # alone (its head digits are the area code).
        assert once == (f"@~{_hex12('555.1234567')}.co~{_hex12(matched)}")
        twice = scrub_pii(once, salt="")
        assert scrub_pii(twice, salt="") == twice

    def test_phone_only_stays_strictly_idempotent_with_domestic_matches(self) -> None:
        once = scrub_pii(
            "(415) 555-2671 415-555-2672 +14155552673",
            ["contact_phone"],
            salt="",
        )
        assert scrub_pii(once, ["contact_phone"], salt="") == once

    def test_a_rejected_leading_one_group_grows_past_its_bridge(self) -> None:
        # A leading-`1` 10-digit group the group re-scan rejects must not
        # be spent when a bridged 11th digit can still complete the
        # 11-digit NANP shape: spending the rejection leaves a residue
        # pass 2 re-anchors as a fresh match (non-idempotence). Every
        # rejection reason except the clean start can change by growing
        # the group, so each candidate scrubs WHOLE on the first pass.
        for text, matched in (
            ("(1234567889) 0 555-123-4567", ("(1234567889) 0", "555-123-4567")),
            ("1234567889 0 555-123-4567", ("1234567889 0", "555-123-4567")),
            ("1999-01-15 12 0 555-123-4567", ("1999-01-15 12 0", "555-123-4567")),
            ("127.0.0.1 8080 0 555-123-4567", ("127.0.0.1 8080 0", "555-123-4567")),
            ("192.168.100.1 - 0 555-123-4567", ("192.168.100.1 - 0", "555-123-4567")),
        ):
            once = scrub_pii(text, ["contact_phone"], salt="")
            expected = text
            for m in matched:
                expected = expected.replace(m, _phone_token(m), 1)
            assert once == expected, text
            # The residue the old spend left behind re-fired on pass 2.
            assert scrub_pii(once, ["contact_phone"], salt="") == once, text

    def test_a_rejected_leading_one_group_overshoot_preserves_the_prefix(self) -> None:
        # The growth past a rejected leading-`1` group must not corrupt
        # the non-phone prefix it grew from: an overshoot at the 12th
        # digit re-anchors past the rejected group (the bridge space),
        # never into it.
        for text in ("1999-01-15 12 4567-8901", "127.0.0.1 8080 456-789"):
            assert scrub_pii(text, ["contact_phone"], salt="") == text, text

    def test_an_ip_port_pair_bridged_to_one_digit_stays_a_non_phone(self) -> None:
        # The growth's upper boundary: at eleven digits the group is
        # STILL ipv4+port (`192.168.100.1 0`), so it is spent rejected
        # and the pair survives — only the following phone scrubs, on
        # pass 1, and the output is a fixed point.
        text = "192.168.100.1 0 415-555-2671"
        once = scrub_pii(text, ["contact_phone"], salt="")
        assert once == f"192.168.100.1 0 {_phone_token('415-555-2671')}"
        assert scrub_pii(once, ["contact_phone"], salt="") == once

    def test_a_dirty_start_leading_one_group_spends_the_rejection(self) -> None:
        # A dirty-start leading-`1` 10-digit group cannot grow into the
        # 11-digit shape (the clean start cannot change by growing), so
        # the rejection is spent and the bridged group still scrubs whole.
        # Without the clean-start guard the dirty group would stay unspent,
        # grow to eleven rejected digits, and leak `15-555-2671`.
        text = "a1234567890 4 15-555-2671"
        once = scrub_pii(text, ["contact_phone"], salt="")
        assert once == f"a1234567890 {_phone_token('4 15-555-2671')}"
        assert scrub_pii(once, ["contact_phone"], salt="") == once

    def test_hex_or_tilde_glued_runs_are_identifier_fragments(self) -> None:
        # H2/H3: the clean-boundary rule pins `~` + lowercase a-f as the
        # exact dirty set (the token-interior alphabet), not "letters".
        for text in (
            "job255128-4096",
            "value~255-123-4567",
            "ref c415-555-2671",
            "ref a415-555-2671",
            "ref f415-555-2671",
        ):
            assert scrub_pii(text, ["contact_phone"], salt="") == text, text

    def test_non_hex_letters_are_clean_boundaries(self) -> None:
        # g/z and uppercase A-F are clean: the domestic shape still fires.
        for text, matched in (
            ("jobg415-555-2671", "415-555-2671"),
            ("jobz415-555-2671", "415-555-2671"),
            ("jobG415-555-2671", "415-555-2671"),
            ("jobA415-555-2671", "415-555-2671"),
            ("jobF415-555-2671", "415-555-2671"),
        ):
            out = scrub_pii(text, ["contact_phone"], salt="")
            assert out != text, text
            assert matched not in out, text

    @pytest.mark.parametrize(
        "text",
        [
            "2024-01-15 12:34:56",
            "2024-01-15 12:34:56,789",
            "2024-01-15 12:34:56.789",
            "2024-01-15 12:34:56+00:00",
            "2024-01-15 12:34",
            "2024-01-15 12",
            "2023-12-31 23:59:59",
            "2025-06-30 00:00:00",
            "[2024-01-15 12:34:56]",
            "127.0.0.1 8080",
            "INFO connect 127.0.0.1 8080 failed",
            "255.255.255.0",
            "config netmask=255.255.255.0 gateway=10.0.0.1",
        ],
    )
    def test_timestamps_ipv4_netmasks_and_ip_port_pairs_are_not_phones(
        self, text: str
    ) -> None:
        assert scrub_pii(text, ["contact_phone"]) is text
        assert scrub_pii(text) is text

    def test_realistic_log_line_preserves_timestamp_while_redacting_email(self) -> None:
        text = "2024-01-15 12:34:56,789 INFO login user=alice@example.com ok"
        out = scrub_pii(text, salt="")
        assert out.startswith("2024-01-15 12:34:56,789 INFO login user=@example.com~")
        assert "alice@example.com" not in out

    @pytest.mark.parametrize(
        "text",
        [
            "96964210-92db-4a47-b4e4-861204680757",
            "96964210-92DB-4A47-B4E4-861204680757",
            "DEADBEEF-1234-5678-90AB-CDEF12345678",
            "ABCDEF12-3456-7890-ABCD-EF1234567890",
            "\u00e996964210-92db-4a47-b4e4-861204680757",
            "\u066196964210-9bdb-4a47-b4e4-861204680757",
            "96964210-92db-4a47-b4e4-861204680757\u0661",
            "(96964210-92db-4a47-b4e4-861204680757)",
            "run_id=96964210-92db-4a47-b4e4-861204680757",
            "1 96964210-92db-4a47-b4e4-861204680757",
        ],
    )
    def test_canonical_uuids_are_not_phones(self, text: str) -> None:
        # The domestic breaker: a canonical RFC 4122 / 9562 UUID bounded by
        # non-ASCII-alphanumeric chars is opaque non-phone material. The
        # borrowed identity is the point — the pass must not even rebuild
        # the string. The boundary test is ASCII-only, so the multi-byte
        # `é` and the Arabic-Indic `١` leave the UUID intact.
        assert scrub_pii(text, ["contact_phone"]) is text
        assert scrub_pii(text) is text
        rep = scrub_pii_report(text, ["contact_phone"], salt="")
        assert rep["text"] == text
        assert rep["spans"] == []

    def test_phones_adjacent_to_canonical_uuids_still_scrub(self) -> None:
        # Including the shape that used to leak silently: an all-digit UUID
        # tail merging with the space-separated phone after it. Each case
        # keeps the UUID byte-for-byte and tokens exactly the phone.
        for text, expected in (
            (
                "415-555-2671 96964210-92db-4a47-b4e4-861204680757",
                f"~{_hex12('415-555-2671')} 96964210-92db-4a47-b4e4-861204680757",
            ),
            (
                "deadbeef-92db-4a47-b4e4-abcdef012345 415 555-2671",
                f"deadbeef-92db-4a47-b4e4-abcdef012345 ~{_hex12('415 555-2671')}",
            ),
            (
                "(10000000-0000-1000-0000-000012345678 415 555-2671",
                f"(10000000-0000-1000-0000-000012345678 ~{_hex12('415 555-2671')}",
            ),
        ):
            out = scrub_pii(text, ["contact_phone"], salt="")
            assert out == expected, text
            assert scrub_pii(out, ["contact_phone"], salt="") == out, text

    def test_a_plus_led_run_keeps_the_international_grammar(self) -> None:
        # The breaker is domestic-only: a `+` marks international territory,
        # so the quoted-pin grammar still tokenizes its prefix.
        text = "+96964210-92db-4a47-b4e4-861204680757"
        out = scrub_pii(text, ["contact_phone"], salt="")
        assert out == f"+96~{_hex12('+96964210-92')}" + text[12:]


class TestApiKeyZoo:
    """The api_keys rule: the credential scrub, an extension past the
    source's two-rule contact contract the same way the domestic phone
    matcher is. The leak vector is the error text itself: provider and
    platform error strings can quote the credential back (five private
    consumers evidenced; the strongest, a platform whose own code
    comments that a vendor auth failure "can quote the key" and keeps the
    full text in an admin-served ledger), and telemetry is the one store
    a purge cannot reach. The family set is the evidence-backed closed
    set, including Slack, Stripe, AWS, and the major-service rows — each
    family a literal prefix plus a minimal tail in its pinned alphabet,
    longest-prefix-first with fall-through, never mid-token. The token
    keeps the family prefix verbatim (WHICH credential to rotate) over the
    digest of the full match; ``salt=None``
    salts key digests with the same ``tors/scrub_pii/v1`` tag every other
    rule uses — one unified default across the whole surface."""

    @pytest.mark.parametrize(("text", "prefix"), _KEY_VECTORS, ids=[v[1] for v in _KEY_VECTORS])
    def test_every_family_scrubs_with_its_verbatim_prefix(self, text: str, prefix: str) -> None:
        # The token is <family prefix>~<first 12 hex of sha256(salt +
        # FULL match)>: the prefix verbatim (the non-secret half), the
        # digest over prefix + tail, derived here independently of both
        # tors and the parity oracle (hashlib, the third-transcription
        # discipline).
        assert scrub_pii(text, ["api_keys"], salt="") == _key_token(prefix, text)
        # The default-rules call composes identically: keys first, and
        # every battery vector is contact-inert by construction.
        assert scrub_pii(text, salt="") == _key_token(prefix, text)

    @pytest.mark.parametrize(
        ("label", "text"), _KEY_NON_MATCHES, ids=[n for n, _ in _KEY_NON_MATCHES]
    )
    def test_the_documented_non_matches_are_identity(self, label: str, text: str) -> None:
        # One under every distinct minimum, the uppercase spelling, the
        # bare prefix, the mid-token prefix, and the JWT spellings that
        # are not three maximal base64url segments behind the marker.
        # Identity at default rules: no key family fires and no contact
        # shape rides inside (the tails are contact-inert by design).
        assert scrub_pii(text, salt="") is text

    def test_jwt_segments_beyond_the_third_survive_verbatim(self) -> None:
        # The grammar matches exactly three maximal segments: a 4-segment
        # token keeps `.d`, and a 5-part JWE keeps `.d.e`.
        assert scrub_pii("Bearer eyJa.b.c.d", ["api_keys"], salt="") == (
            f"Bearer~{_hex12('Bearer eyJa.b.c')}.d"
        )
        assert scrub_pii("Bearer eyJa.b.c.d.e", ["api_keys"], salt="") == (
            f"Bearer~{_hex12('Bearer eyJa.b.c')}.d.e"
        )

    @pytest.mark.parametrize(
        ("scheme", "sep"),
        [
            ("Bearer", " "),
            ("bearer", " "),
            ("BEARER", " "),
            ("bEaReR", " "),
            ("Bearer", "\t"),
            ("Bearer", "  "),
            ("Bearer", "\n"),
            ("Bearer", "\r\n"),
        ],
    )
    def test_jwt_marker_matches_case_insensitive_scheme_and_whitespace(
        self, scheme: str, sep: str
    ) -> None:
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc"
        text = f"{scheme}{sep}{jwt}"
        out = scrub_pii(text, ["api_keys"], salt="")
        assert out == f"{scheme}~{_hex12(text)}"
        assert scrub_pii(out, ["api_keys"], salt="") is out

    def test_an_empty_body_pem_is_still_both_markers(self) -> None:
        # Adjacent markers with nothing between them: both markers are
        # present, so the degenerate block matches whole.
        text = "-----BEGIN RSA PRIVATE KEY----------END RSA PRIVATE KEY-----"
        assert scrub_pii(text, ["api_keys"], salt="") == _key_token("PEM", text)

    def test_a_mismatched_end_inside_the_body_does_not_terminate(self) -> None:
        # The first END whose words verify wins: the stranger's END line
        # is body material, and the block runs whole to its own END.
        text = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEpAIBAAKCAQEA7b\n"
            "-----END EC PRIVATE KEY-----\n"
            "-----END RSA PRIVATE KEY-----"
        )
        assert scrub_pii(text, ["api_keys"], salt="") == _key_token("PEM", text)

    def test_an_azure_key_inside_a_connection_string(self) -> None:
        # The realistic context: the match is the marker plus its maximal
        # tail only, and the `;`-separated fields around it survive.
        secret = _azure_tail(44)
        matched = "AccountKey=" + secret
        text = f"DefaultEndpointsProtocol=https;AccountName=acct;{matched};EndpointSuffix=core"
        assert scrub_pii(text, ["api_keys"], salt="") == (
            "DefaultEndpointsProtocol=https;AccountName=acct;"
            f"{_key_token('AccountKey=', matched)};EndpointSuffix=core"
        )

    def test_a_dot_after_a_ya29_key_is_not_the_tail(self) -> None:
        # The `ya29.` dot is prefix, not tail: the tail stops at the next
        # dot, and `.x.co` survives the match.
        key = "ya29." + _key_tail(20)
        assert scrub_pii(key + ".x.co", ["api_keys"], salt="") == (
            f"{_key_token('ya29.', key)}.x.co"
        )

    def test_keys_at_string_start_and_end(self) -> None:
        # The boundary rule's clean edge cases: position 0 is clean, a
        # key running to the string's end matches, and the first
        # non-charset byte (punctuation, whitespace) ends the tail.
        key = "cn-" + _key_tail(20)
        assert scrub_pii(key, salt="") == _key_token("cn-", key)
        assert scrub_pii(key + " rotated", salt="") == _key_token("cn-", key) + " rotated"
        assert scrub_pii("rotate " + key, salt="") == "rotate " + _key_token("cn-", key)
        assert scrub_pii(key + "!", salt="") == _key_token("cn-", key) + "!"
        # A dot is not tail charset for any family (only the JWT grammar
        # carries dots, inside its own marker-scoped shape).
        assert scrub_pii(key + ".x.co", salt="") == _key_token("cn-", key) + ".x.co"

    def test_the_longest_prefix_wins_and_falls_through(self) -> None:
        # `sk-ant-` outranks bare `sk-` when its own grammar holds...
        key = "sk-ant-" + _key_tail(40)
        assert scrub_pii(key, ["api_keys"], salt="") == _key_token("sk-ant-", key)
        # ...and when it does not (one under the Anthropic minimum), the
        # longest-first discipline falls through to the bare `sk-`
        # family, whose tail swallows the `ant-` spelling: still
        # scrubbed, with the generic prefix. `wd-` shows the other side:
        # no fall-through to `w-` (the prefixes disagree at their second
        # char), so one under stays one under.
        short = "sk-ant-" + _key_tail(19)
        assert scrub_pii(short, ["api_keys"], salt="") == _key_token("sk-", short)

    def test_a_prefix_glued_to_a_charset_char_is_mid_token(self) -> None:
        # The boundary rule: `x` is tail-charset material, so the `ak-`
        # inside `xak-...` is that token's fragment, never a family head
        # — the same reasoning as the phone rule's clean-boundary cut.
        text = "xak-" + _key_tail(48)
        assert scrub_pii(text, ["api_keys"], salt="") == text
        # A second key glued directly after a key token's digest hex is
        # mid-token the same way (the hex is charset material),
        # conservative and documented; word-separated keys both scrub.
        first = scrub_pii("sk-" + _key_tail(48), ["api_keys"], salt="")
        second = "ghp_" + _key_tail(36)
        glued = first + second
        assert scrub_pii(glued, ["api_keys"], salt="") == glued
        assert scrub_pii(first + " " + second, ["api_keys"], salt="") == (
            first + " " + _key_token("ghp_", second)
        )

    def test_hyphen_left_boundary_distinguishes_unambiguous_prefixes_from_kebab_heads(
        self,
    ) -> None:
        aws = "AKIA" + "B2C4E6G8H1J3K5M9"
        hf = "hf_" + _key_tail(20)
        gsk = "gsk_" + _key_tail(20)
        sk_proj = "sk-proj-" + _key_tail(20)
        sk_ant = "sk-ant-" + _key_tail(20)
        stripe = "sk_live_" + _key_tail(24)
        slack = "xoxb-1-2-abcdefabcdef"
        for lead, token, head in [
            ("-", aws, "AKIA"),
            ("build-", hf, "hf_"),
            ("build-", gsk, "gsk_"),
            ("-", sk_proj, "sk-proj-"),
            ("-", sk_ant, "sk-ant-"),
            ("my-app-", stripe, "sk_live_"),
            ("prefix-", slack, "xoxb"),
        ]:
            text = f"{lead}{token}"
            once = scrub_pii(text, ["api_keys"], salt="")
            assert once == f"{lead}{_key_token(head, token)}", text
            assert scrub_pii(once, ["api_keys"], salt="") is once

        for untouched in [
            f"my_{aws}",
            f"env_{hf}",
            "deploy-cn-north-1-production-service-v2",
            "project-xai-explainability-pipeline",
            "region-ak-anchorage-production-cluster",
            "report-wk-2026-12-weekly-summary-final",
            "edge-fw-production-ingress-policy-v3",
            "locale-sk-slovakia-translations-bundle",
            "-Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc",
        ]:
            assert scrub_pii(untouched, ["api_keys"], salt="") is untouched

    def test_a_key_glued_to_contact_material_is_mid_token(self) -> None:
        # Boundary rule past word boundaries: a key glued with zero
        # separator to a phone number's last digit, an email domain's last
        # letter, or a prior token's digest hex is mid-token exactly the way `xak-` is — the keys
        # pass leaves it WHOLE, and no later pass can recover it (the
        # contact passes still scrub their own matches). Pinned so any
        # future widening of the boundary rule is a deliberate grammar
        # change with this corner named, never a drift.
        key = "sk-" + _key_tail(48)
        for text in (
            "+14155552671" + key,
            "415-555-2671" + key,
            "a@b.co" + key,
            "+14~abc123def456" + key,
        ):
            assert scrub_pii(text, ["api_keys"], salt="") == text
        # The composed pipeline scrubs the contact half; the glued key
        # survives whole — the documented mid-token cut applied to
        # contact glue.
        assert scrub_pii("+14155552671" + key, salt="") == (f"+14~{_hex12('+14155552671')}{key}")

    def test_glued_keys_merge_into_one_maximal_tail(self) -> None:
        # The tail run is maximal: a second key's whole spelling is
        # charset material for the first family's tail, so the pair is
        # ONE match (over-redaction in the safe direction).
        a = "sk-" + _key_tail(48)
        b = "ghp_" + _key_tail(36)
        assert scrub_pii(a + b, ["api_keys"], salt="") == _key_token("sk-", a + b)

    def test_the_jwt_family_is_marker_scoped(self) -> None:
        # A bare eyJ-shaped triple is never touched: one consumer's API
        # legitimately carries eyJ-shaped non-secret cursors, so the JWT
        # family fires only behind the literal `Bearer ` marker.
        cursor = _JWT[len("Bearer ") :]
        assert scrub_pii(cursor, salt="") is cursor
        # Segments are [A-Za-z0-9_-]+ of any length >= 1: a 4-char middle
        # segment is a fine JWT shape, three segments being the grammar.
        jwt = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.c2ln.dozjgNryP4J3jVmNHc0FKW3YtV9"
        assert scrub_pii(jwt, ["api_keys"], salt="") == _key_token("Bearer", jwt)

    def test_none_uses_the_unified_default_tag_for_every_rule(self) -> None:
        # salt=None resolves to ONE tag for the whole surface:
        # "tors/scrub_pii/v1", the same constant the contact and
        # structured rules digest with.
        key = "sk-" + _key_tail(48)
        assert scrub_pii(key) == f"sk-~{_hex12('tors/scrub_pii/v1' + key)}"

    def test_the_default_salt_is_shared_by_contacts_and_keys(self) -> None:
        key = "sk-" + _key_tail(48)
        text = "a@b.co " + key
        assert scrub_pii(text) == (
            f"@b.co~{_hex12('tors/scrub_pii/v1' + 'a@b.co')} "
            f"sk-~{_hex12('tors/scrub_pii/v1' + key)}"
        )

    def test_an_explicit_salt_applies_to_every_rule(self) -> None:
        key = "sk-" + _key_tail(48)
        text = "a@b.co +14155552671 " + key
        assert scrub_pii(text, salt="site") == (
            f"@b.co~{_hex12('site' + 'a@b.co')} "
            f"+14~{_hex12('site' + '+14155552671')} "
            f"sk-~{_hex12('site' + key)}"
        )

    def test_empty_salt_is_the_unsalted_digest_for_every_rule(self) -> None:
        key = "sk-" + _key_tail(48)
        text = "a@b.co +14155552671 " + key
        assert scrub_pii(text, salt="") == (
            f"@b.co~{_hex12('a@b.co')} +14~{_hex12('+14155552671')} sk-~{_hex12(key)}"
        )

    def test_keys_only_leaves_contact_material_alone(self) -> None:
        text = "a@b.co +14155552671 " + _OPENAI
        assert scrub_pii(text, ["api_keys"], salt="") == (
            f"a@b.co +14155552671 {_key_token('sk-', _OPENAI)}"
        )

    def test_none_composes_the_default_rules_keys_first(self) -> None:
        key = "sk-" + _key_tail(48)
        text = "a@b.co +14155552671 " + key
        expected = f"@b.co~{_hex12('a@b.co')} +14~{_hex12('+14155552671')} {_key_token('sk-', key)}"
        assert scrub_pii(text, salt="") == expected
        # ...and caller order is irrelevant, duplicates dedupe.
        assert scrub_pii(text, ["contact_phone", "api_keys", "contact_email"], salt="") == expected
        assert scrub_pii(key, ["api_keys", "api_keys"], salt="") == _key_token("sk-", key)

    def test_a_key_shaped_email_local_part_is_eaten_by_the_keys_pass(self) -> None:
        # keys BEFORE email, both orders of the composition pinned: the
        # keys pass tokenizes the key-shaped local part first, and the
        # email pass never sees the address whole — it fires on the key
        # token's digest hex as a fresh local part (hex is local-class
        # material), so the domain tokens too and the token prefix
        # survives. The email-only call eats the whole address as ONE
        # match (every key char is local-class), the divergence the pass
        # order exists to prevent. The composed output converges.
        key = "sk-" + _key_tail(48)
        text = key + "@x.co"
        keys_first = scrub_pii(text, salt="")
        hex12 = _hex12(key)
        assert keys_first == f"sk-~@x.co~{_hex12(hex12 + '@x.co')}"
        assert scrub_pii(text, ["contact_email"], salt="") == _email_token(text)
        assert scrub_pii(keys_first, salt="") is keys_first

    def test_a_key_bearing_a_phone_shape_is_eaten_whole(self) -> None:
        # keys BEFORE phone: a dash-separated ten-digit run inside a key
        # tail would be a domestic match if the phone pass ran first; the
        # canonical order runs keys first, so the phone pass sees only
        # the token (its `~` + 12 hex is a breaker) and the digits never
        # surface. The phone-only contrast shows what the order prevents.
        key = "sk-proj-415-555-2671" + _key_tail(20)
        text = "leaked " + key + " in an error"
        out = scrub_pii(text, salt="")
        assert out == f"leaked {_key_token('sk-proj-', key)} in an error"
        assert "415~" not in out
        phone_only = scrub_pii(text, ["contact_phone"], salt="")
        # The domestic matcher ate the run (the leading `-` absorbed
        # into the match) and its token keeps no digits: the digest
        # alone, byte-exact.
        assert phone_only == (
            "leaked sk-proj" + _phone_token("-415-555-2671") + _key_tail(20) + " in an error"
        )

    def test_a_number_after_a_key_token_keeps_its_clean_run(self) -> None:
        # A key token's digest (`~` + 12 hex) is a token span for the
        # phone pass's existing generic breaker, and the byte after it is
        # a clean boundary: the number after a scrubbed key scrubs
        # exactly, never composed with the digest tail.
        key = "fw-" + _key_tail(48)
        text = key + " 415-555-2671"
        assert scrub_pii(text, salt="") == (
            f"{_key_token('fw-', key)} {_phone_token('415-555-2671')}"
        )

    @pytest.mark.parametrize(("text", "prefix"), _KEY_VECTORS, ids=[v[1] for v in _KEY_VECTORS])
    def test_key_tokens_are_fixed_points(self, text: str, prefix: str) -> None:
        # Idempotence by construction, verified per family: the token's
        # prefix ends in `-`/`_` (or is `AIza`/`Bearer`), the byte after
        # it is `~` (never tail charset), and no family prefix can be
        # spelled inside 12 lowercase digest hex — so the second scrub
        # never fires a rule and returns the original object.
        once = scrub_pii(text, salt="")
        assert once == _key_token(prefix, text)
        assert scrub_pii(once, salt="") is once


class TestKeysAfterEscapeSequences:
    """The boundary rule's escape exception: a family head directly
    after a COMPLETE escape sequence (``%XX``, ``\\uXXXX``, ``\\xHH``,
    ``\\NNN`` octal, ``\\X``) is a clean boundary and scrubs, because
    the escape's tail letter/digit is key-charset material but
    formatting, not the word a key head would be glued to. That is the
    shape logs actually arrive in: JSON strings escape the newline
    (``\\n``), .NET spellings escape quotes (``\\u0027``), URLs
    percent-encode the ``=`` (``%3D``), C byte reprs spell control
    bytes (``\\x1f``), and git quotes non-ASCII paths in octal
    (``\\346…``) — and a head classified mid-token there is a silent
    under-redaction: the failure mode this scrubber exists to prevent.
    The exception is exactly as narrow as its cause: the sequence must
    be complete and directly before the head, an escaped backslash
    stays a literal (odd-backslash count on every backslash-led arm
    but ``\\uXXXX`` — see the pinned wart below), and token digests
    (hex, no ``\\`` or ``%``) keep their mid-token cut."""

    @pytest.mark.parametrize(
        ("escape", "key", "prefix"),
        [
            ("\\n", "sk-proj-" + _key_tail(24), "sk-proj-"),
            ("\\u0027", "sk-ant-api03-" + _key_tail(40), "sk-ant-"),
            ("%3D", "AIza" + _key_tail(35), "AIza"),
            ("\\x1f", "sk-proj-" + _key_tail(24), "sk-proj-"),
            ("\\x0a", "sk-ant-api03-" + _key_tail(40), "sk-ant-"),
            ("\\x20", "glpat-" + _key_tail(20), "glpat-"),
            ("\\101", "sk-proj-" + _key_tail(24), "sk-proj-"),
            ("\\12", "sk-proj-" + _key_tail(24), "sk-proj-"),
            ("\\n", "gho_" + _key_tail(36), "gho_"),
            ("\\n", "ghu_" + _key_tail(36), "ghu_"),
            ("\\n", "ghs_" + _key_tail(36), "ghs_"),
            ("\\n", "ghr_" + _key_tail(36), "ghr_"),
            ("%2F", "glpat-" + _key_tail(20), "glpat-"),
        ],
        ids=[
            "json-newline",
            "dotnet-quote",
            "url-equals",
            "c-byte-repr",
            "c-byte-repr-newline",
            "c-byte-repr-space",
            "octal-three-digit",
            "octal-two-digit",
            "gho",
            "ghu",
            "ghs",
            "ghr",
            "glpat",
        ],
    )
    def test_a_key_after_a_complete_escape_still_scrubs(
        self, escape: str, key: str, prefix: str
    ) -> None:
        # The head fires and tokens exactly as it would after a real
        # newline or space: the escape rides through verbatim before the
        # token, the digest is of the FULL key (prefix + tail) alone.
        assert scrub_pii(f"err:{escape}{key}", ["api_keys"], salt="") == (
            f"err:{escape}{_key_token(prefix, key)}"
        )
        # The default-rules call composes identically.
        assert scrub_pii(f"err:{escape}{key}", salt="") == (
            f"err:{escape}{_key_token(prefix, key)}"
        )

    def test_a_jwt_and_a_pem_after_an_escape_still_scrub(self) -> None:
        # The boundary rule gates the marker/span grammars too: the JWT
        # marker and both PEM markers fire behind escapes the same way.
        assert scrub_pii("x\\u0027" + _JWT, ["api_keys"], salt="") == (
            f"x\\u0027{_key_token('Bearer', _JWT)}"
        )
        assert scrub_pii("x\\n" + _PGP_PEM, ["api_keys"], salt="") == (
            f"x\\n{_key_token('PEM', _PGP_PEM)}"
        )
        # The PGP label itself (` PRIVATE KEY BLOCK-----`) is the span
        # family's accepted close: the whole block is the match.
        assert scrub_pii(_PGP_PEM, salt="") == _key_token("PEM", _PGP_PEM)

    def test_an_escaped_backslash_stays_mid_token(self) -> None:
        # `\\n` is an escaped backslash followed by a LITERAL n: the
        # escape exception counts backslashes, the neighbor stays a
        # word's tail letter, and the head after it is mid-token (the
        # `xak-...` cut), preserved whole, identity object.
        key = "sk-proj-" + _key_tail(24)
        text = f"err:\\\\n{key}"
        assert scrub_pii(text, salt="") is text

    def test_an_escaped_backslash_before_xHH_stays_mid_token(self) -> None:
        # `\\x41` is an escaped backslash followed by the LITERAL x41:
        # the `\xHH` arm recounts backslashes (the run before the `x`
        # must be ODD), the trailing digit stays a literal mid-token
        # byte, and the key glued after it is preserved whole. The
        # negative the naive backslash+x+hex check fails.
        key = "sk-proj-" + _key_tail(24)
        text = f"err:\\\\x41{key}"
        assert scrub_pii(text, salt="") is text

    def test_an_escaped_backslash_before_octal_stays_mid_token(self) -> None:
        # `\\101` is an escaped backslash followed by the LITERAL 101:
        # the `\NNN` arm recounts backslashes the same way, the trailing
        # digit stays mid-token, the key after it preserved whole.
        key = "sk-proj-" + _key_tail(24)
        text = f"err:\\\\101{key}"
        assert scrub_pii(text, salt="") is text

    def test_a_partial_xHH_escape_stays_mid_token(self) -> None:
        # The exception opens on a COMPLETE sequence: `\x4` + a key head
        # is one hex digit short of `\xHH`, the digit is a literal
        # mid-token byte, the key preserved whole.
        key = "sk-proj-" + _key_tail(24)
        text = f"err:\\x4{key}"
        assert scrub_pii(text, salt="") is text

    def test_octal_maximal_munch_keeps_a_fourth_digit_mid_token(self) -> None:
        # The octal arm's munch is maximal: `\1234` is escape `\123` +
        # a LITERAL 4, the fourth digit a mid-token byte, the key glued
        # after it preserved whole — while the same escape without the
        # fourth digit is a boundary.
        key = "sk-proj-" + _key_tail(24)
        four = f"err:\\1234{key}"
        assert scrub_pii(four, salt="") is four
        assert scrub_pii(f"err:\\123{key}", salt="") == (
            f"err:\\123{_key_token('sk-proj-', key)}"
        )

    def test_the_u_arm_position_pins_without_recounting(self) -> None:
        # The documented wart, pinned as the released behavior: the
        # `\uXXXX` arm pins its backslash at a fixed offset and does not
        # recount what precedes it, so `\\u0027` (an escaped backslash +
        # the LITERAL u0027) reads as a complete escape and the key
        # after it redacts — an over-trigger, the safe direction
        # (over-redaction only). The backslash-led arms added since
        # (`\xHH`, `\NNN`) DO recount; this pin is the asymmetric
        # spelling kept honest, not a license to widen.
        key = "sk-proj-" + _key_tail(24)
        glued = f"err:\\\\u0027{key}"
        assert scrub_pii(glued, salt="") == f"err:\\\\u0027{_key_token('sk-proj-', key)}"

    def test_a_partial_or_distant_escape_stays_mid_token(self) -> None:
        # The exception opens on a COMPLETE escape DIRECTLY before the
        # head: one hex digit is prose, and a complete escape with word
        # letters after it leaves those letters as the head's neighbor.
        key = "sk-" + _key_tail(48)
        for text in (f"x%3s{key}", f"x%41abcs{key[1:]}"):
            assert scrub_pii(text, ["api_keys"], salt="") is text

    def test_a_key_after_a_real_newline_still_scrubs_the_same_way(self) -> None:
        # The control the exception was measured against: the real
        # newline fired before, and its token equals the escaped
        # spelling's; the escape exception changes WHERE a key is
        # recognized, never WHAT token it gets.
        key = "sk-proj-" + _key_tail(24)
        real = scrub_pii("err:\n" + key, salt="")
        assert real == f"err:\n{_key_token('sk-proj-', key)}"
        assert scrub_pii("err:\\n" + key, salt="") == f"err:\\n{_key_token('sk-proj-', key)}"

    def test_benign_escapes_without_keys_are_the_identity(self) -> None:
        # The over-masking control: escaped and percent-encoded prose
        # with no family head passes through untouched, original object.
        for text in (
            "err: 100%3D and \\u0027 and \\n and %2F",
            "C:\\Users\\n%41profiles",
        ):
            assert scrub_pii(text, salt="") is text

    def test_a_token_digest_keeps_its_mid_token_cut(self) -> None:
        # The regression guard for the exception itself: a key glued to
        # a token's digest hex stays mid-token (the digest is hex, no
        # `\` or `%`, so the exception can never alias it), conservative
        # and documented; the word-separated key still scrubs.
        first = scrub_pii("sk-" + _key_tail(48), ["api_keys"], salt="")
        second = "glpat-" + _key_tail(20)
        glued = first + second
        assert scrub_pii(glued, ["api_keys"], salt="") == glued
        assert scrub_pii(first + " " + second, ["api_keys"], salt="") == (
            first + " " + _key_token("glpat-", second)
        )

    def test_the_report_span_starts_at_the_head_not_the_escape(self) -> None:
        # The report's span coordinates: the keys pass replaces the key
        # alone (the escape rides through), so the span starts at the
        # head byte, in input codepoint indices.
        key = "sk-proj-" + _key_tail(24)
        rep = scrub_pii_report(f"err:\\n{key}", salt="")
        assert rep["spans"] == [
            {"type": "api_keys:openai", "start": 6, "end": 6 + len(key)}
        ]


class TestGitlabDocumentedPrefixSet:
    """The GitLab rows as one evidence pass: the token-prefix set of
    GitLab's documented token overview (docs.gitlab.com/security/tokens)
    — ``glpat-``, ``glagent-``, ``glsoat-``, ``glrtr-``, ``glcbt-``,
    ``glptt-``, ``glimt-``, ``gloas-``, ``glft-``, ``gldt-``, ``glrt-``
    — one row per prefix over the same conservative 20-char shared tail,
    so a sibling prefix is a table row, never a separate code path. The
    boundary matrix below embeds every prefix in the shapes that test
    escaping and adjacency: behind each escape spelling, and glued to ``-``
    and ``_`` runs on both the tail side (one maximal match) and the head
    side (the documented mid-token cut)."""

    def _key(self, prefix: str) -> str:
        return prefix + _key_tail(20)

    @pytest.mark.parametrize(
        "prefix",
        [
            "glpat-",
            "glagent-",
            "glsoat-",
            "glrtr-",
            "glcbt-",
            "glptt-",
            "glimt-",
            "gloas-",
            "glft-",
            "gldt-",
            "glrt-",
        ],
    )
    def test_every_documented_gitlab_prefix_redacts(self, prefix: str) -> None:
        # Bare in prose: the head fires after a space (and after
        # punctuation — `=` is the log-assignment shape), token with the
        # verbatim prefix, digest over the full key.
        key = self._key(prefix)
        assert scrub_pii(f"token {key}", salt="") == f"token {_key_token(prefix, key)}"
        assert scrub_pii(f"token={key}", salt="") == f"token={_key_token(prefix, key)}"
        # The gitlab-only selection scrubs the same way.
        assert scrub_pii(key, ["api_keys"], families=["gitlab"], salt="") == (
            _key_token(prefix, key)
        )

    @pytest.mark.parametrize(
        "escape",
        ["%2F", "\\u0027", "\\x1f", "\\n", "\\"],
        ids=["pct", "dotnet", "c-byte-repr", "json-newline", "backslash-literal"],
    )
    @pytest.mark.parametrize(
        "prefix",
        [
            "glrt-",
            "glrtr-",
            "glcbt-",
            "gldt-",
            "glsoat-",
            "glptt-",
            "glft-",
            "glimt-",
            "glagent-",
            "gloas-",
        ],
    )
    def test_every_gitlab_prefix_after_every_escape_spelling(
        self, prefix: str, escape: str
    ) -> None:
        # The shapes that hid the set: a runner/job/deploy token behind
        # an escaped newline, a percent-encoded separator, a C byte
        # repr, a .NET quote escape — each a complete sequence directly
        # before the head, each a clean boundary.
        key = self._key(prefix)
        assert scrub_pii(f"err:{escape}{key}", salt="") == (
            f"err:{escape}{_key_token(prefix, key)}"
        )

    @pytest.mark.parametrize("glue", ["---", "___", "-----"])
    @pytest.mark.parametrize(
        "prefix",
        ["glrt-", "glrtr-", "glcbt-", "gldt-", "glsoat-", "glft-", "glagent-"],
    )
    def test_a_gitlab_tail_swallows_glued_dash_and_underscore_runs(
        self, prefix: str, glue: str
    ) -> None:
        # Tail-side glue: `-` and `_` are tail-charset bytes, so a run
        # glued to the tail is one maximal match, over-redaction in the
        # safe direction.
        key = self._key(prefix)
        assert scrub_pii(key + glue, salt="") == _key_token(prefix, key + glue)

    @pytest.mark.parametrize("glue", ["-", "-------"])
    @pytest.mark.parametrize(
        "prefix",
        ["glrt-", "glrtr-", "glcbt-", "gldt-", "glsoat-", "glft-", "glagent-"],
    )
    def test_a_gitlab_head_after_hyphen_runs_redacts(
        self, prefix: str, glue: str
    ) -> None:
        # Unambiguous GitLab prefixes accept a literal ASCII hyphen on the left
        # (preserving the leading hyphen run) and converge in one round.
        key = self._key(prefix)
        text = glue + key
        scrubbed = scrub_pii(text, salt="")
        assert scrubbed == glue + _key_token(prefix, key)
        assert scrub_pii(scrubbed, salt="") is scrubbed

    @pytest.mark.parametrize(
        "prefix",
        ["glrt-", "glrtr-", "glcbt-", "gldt-", "glsoat-", "glft-", "glagent-"],
    )
    def test_a_gitlab_head_glued_to_an_underscore_run_is_mid_token(
        self, prefix: str
    ) -> None:
        # Underscore glue remains mid-token (identity object).
        key = self._key(prefix)
        text = "__" + key
        assert scrub_pii(text, salt="") is text


class TestPemGluedToAPrecedingEndMarker:
    """The PEM boundary carve-out: `-` is a key-tail byte, so a block's
    `-----END …-----` close is a dash run of mid-token material, and a
    second block's `-----BEGIN ` head glued to that run never scanned —
    the cert-then-key bundle with the newline squeezed out is the
    realistic shape, and the whole second key survived. A `-----BEGIN `
    literal is now a CLEAN boundary whatever precedes it — a dash run
    (the close's armor), a SHARED CLOSE (the head's five dashes double
    as the previous close's, a word directly before it), or a vendor
    token's tail (a `_`, `+`, `/`, `=` or `.` there is key material, not
    a word) — and the block grammar self-validates downstream (both
    markers, the same words), so a glued complete block redacts whole
    and the glue stays verbatim.

    The line the run logic draws, pinned exactly below: any run too
    short to spell the head at all stays mid-token (no `-----BEGIN `
    literal exists to carve); the END half never anchors the walk (the
    END index sweeps every dash boundary-rule-free); and no non-PEM tail
    may consume a head — the tail run is cut there, so a real key tail
    directly before `-----BEGIN` redacts as TWO spans and the block's
    body never survives."""

    def _rsa_block(self, body: str = "MIIEowIBAAKCAQEA") -> str:
        return (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            + body
            + "\n-----END RSA PRIVATE KEY-----"
        )

    def test_the_reported_cert_then_key_bundle_redacts(self) -> None:
        # The defect's exact repro: a certificate block's END marker
        # with the newline squeezed out against the next BEGIN — the
        # close's five dashes and the RSA block's own five opening
        # dashes are the one ten-dash run the repro spells. The
        # certificate is not itself a family match (the label grammar
        # names PRIVATE KEY); the RSA block glued to that run now scans
        # and redacts whole, its head opening after the run's sixth
        # dash.
        glued = "-----END CERTIFICATE" + "-" * 5 + self._rsa_block()
        head = len("-----END CERTIFICATE-----")
        assert scrub_pii(glued, salt="") == glued[:head] + _key_token("PEM", glued[head:])

    @pytest.mark.parametrize("n", [1, 2, 5, 20], ids=["one", "two", "five", "twenty"])
    def test_glued_dash_runs_of_varying_length_redact(self, n: int) -> None:
        # The carve-out is on the dash directly before the head, not on
        # a fixed run length: any run the head can open inside (the
        # block's own five dashes plus one more) is armor.
        glued = "-----END CERTIFICATE" + "-" * n + self._rsa_block()
        head = len("-----END CERTIFICATE" + "-" * n)
        assert scrub_pii(glued, salt="") == glued[:head] + _key_token("PEM", glued[head:])

    def test_a_key_then_key_bundle_redacts_both_blocks(self) -> None:
        # Two private keys glued close-to-open: the first block's close
        # dashes are the second head's armor — both redact, each its
        # own token.
        second = self._rsa_block("qY4sLk2MnOpQrStUvW")
        glued = _RSA_PEM + second
        assert scrub_pii(glued, salt="") == (
            _key_token("PEM", _RSA_PEM) + _key_token("PEM", second)
        )

    def test_a_begin_sharing_the_close_dash_run_redacts(self) -> None:
        # The shared close, redacted: `…CERTIFICATE-----BEGIN …` — the
        # second BEGIN's dash run is entirely the previous close's (a
        # letter directly before the head), and the close's five dashes
        # double as the head's five. The carve's shared-close case opens
        # the boundary (the word run before the head is the close's last
        # label word), and the block grammar self-validates downstream
        # (both markers, same words), so the RSA block redacts whole —
        # the match STARTS at the shared dash run (the close's dashes
        # are the head's own), and the certificate itself is no family
        # match (the label grammar names PRIVATE KEY), staying verbatim.
        glued = (
            "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----"
            + "BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
        )
        head = "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE"
        assert scrub_pii(glued, salt="") == head + _key_token(
            "PEM", glued[len(head) :]
        )

    def test_a_wordless_end_sharing_its_close_redacts(self) -> None:
        # The shared close, wordless END variant: `-----END-----BEGIN …`
        # — one dash shorter than any carve that needs a dash of the
        # head's own, but the word run before the head (`END`) is the
        # close's last label word, the shared-close carve opens, and the
        # RSA block redacts whole.
        glued = (
            "-----END-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
        )
        assert scrub_pii(glued, salt="") == "-----END" + _key_token(
            "PEM", glued[len("-----END") :]
        )

    def test_an_underscore_glued_head_redacts(self) -> None:
        # `_` is a key-tail byte but NOT a PEM label word byte, so the
        # word-glue carve used to refuse here and the block — body and
        # all — went out verbatim. The carve no longer consults the glue
        # byte's class: a `-----BEGIN ` literal is a boundary, and the
        # block grammar self-validates downstream, so only a complete
        # private-key block can redact. The glue stays verbatim.
        block = self._rsa_block()
        assert scrub_pii("note_" + block, salt="") == "note_" + _key_token(
            "PEM", block
        )

    def test_a_prose_glued_block_redacts_whole(self) -> None:
        # The shared close, prose-glued variant: `zz-----BEGIN …` — the
        # word run before the head is ordinary letters, and the carve
        # opens all the same: the only input past the old behavior is a
        # complete self-validating block, and that block is the secret
        # the scanner exists to redact. The glue word stays verbatim.
        block = self._rsa_block()
        glued = "zz" + block
        assert scrub_pii(glued, salt="") == "zz" + _key_token("PEM", block)

    def test_a_short_key_head_glued_to_a_block_leaves_the_glue(self) -> None:
        # The shared close behind a NON-firing key head: the too-short
        # tail falls through (no match at the key's own head), the walk
        # reaches the shared-close head, and the block redacts while the
        # glue prefix stays verbatim.
        block = self._rsa_block()
        glued = "sk-shorttail" + block
        assert scrub_pii(glued, salt="") == "sk-shorttail" + _key_token("PEM", block)

    def test_a_run_shorter_than_the_head_never_opens(self) -> None:
        # Four dashes between the words: no `-----BEGIN ` head exists,
        # so there is nothing to carve — the input is the identity.
        glued = (
            "-----END CERTIFICATE----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
        )
        assert scrub_pii(glued, salt="") is glued

    def test_a_wordless_end_literal_still_carves_the_next_head(self) -> None:
        # `-----END-----` + a block: the wordless END literal is no
        # first block, but its close is still a dash run, and the next
        # head opens after a dash of its own — the carve-out opens.
        block = self._rsa_block()
        glued = "-----END-----" + block
        assert scrub_pii(glued, salt="") == (
            "-----END-----" + _key_token("PEM", block)
        )

    def test_a_begin_head_directly_after_the_end_word_stays_mid_token(self) -> None:
        # Superseded: this shape was pinned as mid-token under the old
        # carve (no dash of the head's own precedes it) — but it is the
        # shared-close spelling (`END` is the word run before the head),
        # and the shared close now redacts. See
        # test_a_wordless_end_sharing_its_close_redacts above.
        glued = (
            "-----END-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
        )
        assert scrub_pii(glued, salt="") == "-----END" + _key_token(
            "PEM", glued[len("-----END") :]
        )

    @pytest.mark.parametrize(
        ("escape", "escape_id"),
        [("%0A", "pct"), ("\\x0a", "c-byte-repr"), ("\\n", "json-newline")],
    )
    def test_a_pem_head_after_an_escape_then_a_dash_run_redacts(
        self, escape: str, escape_id: str
    ) -> None:
        # Fix-on-fix interaction: the escape spellings and the dash-run
        # carve-out compose — an escaped newline, then the glued close,
        # then the head. The escape arms open the first dash; the
        # carve-out opens the head.
        glued = f"err:{escape}-----END CERTIFICATE" + "-" * 5 + self._rsa_block()
        head = len(f"err:{escape}-----END CERTIFICATE-----")
        assert scrub_pii(glued, salt="") == glued[:head] + _key_token("PEM", glued[head:])

    def test_a_pem_head_directly_after_an_escape_redacts(self) -> None:
        # The escape arm alone (no dash run): a block head directly
        # behind a complete `\xHH` sequence is a clean boundary.
        block = self._rsa_block()
        text = f"err:\\x0a{block}"
        assert scrub_pii(text, salt="") == f"err:\\x0a{_key_token('PEM', block)}"

    def test_a_jwt_segment_cannot_hide_an_adjacent_pem_body(self) -> None:
        # JWT owns a separate segment walk from the vendor table. Its final
        # base64url segment must obey the same PEM-head cut, or this valid
        # glued pair spends the header as JWT material and leaks the body.
        jwt = "Bearer eyJh.b.c"
        block = self._rsa_block()
        glued = jwt + block
        assert scrub_pii(glued, ["api_keys"], salt="") == (
            _key_token("Bearer", jwt) + _key_token("PEM", block)
        )
        rep = scrub_pii_report(glued, ["api_keys"], salt="")
        assert rep["spans"] == [
            {"type": "api_keys:jwt", "start": 0, "end": len(jwt)},
            {"type": "api_keys:pem", "start": len(jwt), "end": len(glued)},
        ]

    def test_a_key_tail_before_the_begin_head_leaves_two_spans(self) -> None:
        # A real key tail directly before `-----BEGIN`: the tail run is
        # CUT at the head (a PEM header is the one position no non-PEM
        # tail may consume through), so the key redacts itself — the
        # close's five dashes are its own charset material — and the
        # block redacts whole. The old outcome here was one match that
        # swallowed the head and emitted the body verbatim: over-redacting
        # the token is the safe direction, but losing the block is not.
        key = "sk-" + _key_tail(48)
        block = self._rsa_block()
        glued = key + "-----" + block
        assert scrub_pii(glued, salt="") == (
            _key_token("sk-", key + "-----") + _key_token("PEM", block)
        )


class TestKeyFamiliesContract:
    """The per-family selection: ``families=`` scopes the api_keys rule to
    a closed set of family names — the library's own closed-set-of-strings
    convention (the ``rules=`` / ``parse_errors_mode`` shape, not bit
    flags: a frozen ``(1<<N)-1`` sentinel would silently exclude the next
    family, and a second paradigm in a strings API is overengineering).
    ``None`` is every family this version knows (the set grows on new
    families — callers needing stability list names explicitly); a list
    selects exactly those families (duplicates dedupe, order is
    irrelevant); ``[]`` and unknown names are ``ValueError``s; and the
    knob is ignored when api_keys is not in the active rules."""

    def test_key_families_is_the_pinned_canonical_tuple(self) -> None:
        # The canonical family-name tuple, in the scanner table's order:
        # the base for "all but X" comprehensions, and the set the
        # unknown-name error names.
        assert KEY_FAMILIES == (
            "openai",
            "anthropic",
            "google",
            "fireworks",
            "modal",
            "github",
            "minted",
            "jwt",
            "aws",
            "xai",
            "gcp_oauth",
            "pem",
            "azure",
            "gitlab",
            "airtable",
            "sendgrid",
            "webhook_secret",
            "huggingface",
            "groq",
            "npm",
            "pypi",
            "slack",
            "stripe",
        )
        assert isinstance(KEY_FAMILIES, tuple)

    def test_a_single_family_selects_only_that_family(self) -> None:
        # families=["jwt"] scrubs only JWTs: the OpenAI key is preserved
        # whole (its grammar held, but its family is unselected — the
        # scanner spends the match without redacting it).
        text = f"{_JWT} {_OPENAI}"
        assert scrub_pii(text, ["api_keys"], families=["jwt"], salt="") == (
            f"{_key_token('Bearer', _JWT)} {_OPENAI}"
        )

    def test_all_but_jwt_leaves_jwts_verbatim_while_scrubbing_everything_else(self) -> None:
        # The maintainer's pinned use case: every family but "jwt" — the
        # JWT survives verbatim (preserved for separate logging) while an
        # OpenAI and an Anthropic key in the same excerpt still scrub.
        anthropic = "sk-ant-api03-" + _key_tail(95)
        text = f"leaked {_OPENAI} and {_JWT} and {anthropic}"
        families = [f for f in KEY_FAMILIES if f != "jwt"]
        assert scrub_pii(text, families=families, salt="") == (
            f"leaked {_key_token('sk-', _OPENAI)} and {_JWT} and {_key_token('sk-ant-', anthropic)}"
        )

    def test_all_but_one_family_is_still_exact(self) -> None:
        # The same recipe for an AWS key beside an OpenAI key: excluding
        # "aws" preserves the AKIA shape whole while the sk- key scrubs.
        text = f"{_AKIA} {_OPENAI}"
        families = [f for f in KEY_FAMILIES if f != "aws"]
        assert scrub_pii(text, families=families, salt="") == (
            f"{_AKIA} {_key_token('sk-', _OPENAI)}"
        )

    def test_duplicates_dedupe_and_order_is_irrelevant(self) -> None:
        text = f"{_JWT} {_AKIA}"
        assert scrub_pii(text, ["api_keys"], families=["jwt", "jwt"], salt="") == scrub_pii(
            text, ["api_keys"], families=["jwt"], salt=""
        )
        assert scrub_pii(text, ["api_keys"], families=["jwt", "aws"], salt="") == scrub_pii(
            text, ["api_keys"], families=["aws", "jwt"], salt=""
        )

    def test_empty_families_is_a_value_error_not_a_silent_no_op(self) -> None:
        # A silent no-op would be a misconfiguration trap: selecting
        # nothing is refused, with the recipe for what to write instead.
        with pytest.raises(ValueError) as exc:
            scrub_pii("a@b.co", families=[])
        assert str(exc.value) == (
            "families selects no key families; use None for all or list names"
        )

    def test_unknown_names_name_the_accepted_set(self) -> None:
        # The exact parse_errors_mode shape: the closed set as a tuple,
        # the offender in Rust's Debug quoting. The set is derived from
        # the tuple (not re-spelled) so only the tuple pin reddens when
        # the next family lands.
        with pytest.raises(ValueError) as exc:
            scrub_pii("a@b.co", families=["ssn"])
        assert str(exc.value) == (
            f'families must be one of ({", ".join(repr(f) for f in KEY_FAMILIES)}), not "ssn"'
        )
        # ...and the derived spelling equals the landed literal.
        assert str(exc.value) == (
            "families must be one of ('openai', 'anthropic', 'google', "
            "'fireworks', 'modal', 'github', 'minted', 'jwt', 'aws', "
            "'xai', 'gcp_oauth', 'pem', 'azure', 'gitlab', 'airtable', "
            "'sendgrid', 'webhook_secret', 'huggingface', 'groq', 'npm', "
            "'pypi', 'slack', 'stripe'), not \"ssn\""
        )

    def test_a_valid_name_plus_an_unknown_one_still_raises(self) -> None:
        with pytest.raises(ValueError, match="gcp_oauth"):
            scrub_pii("a@b.co", families=["jwt", "nope"])

    def test_families_is_harmless_when_api_keys_is_inactive(self) -> None:
        # An irrelevant knob never changes the scrub: a valid selection
        # over a contact-only call is simply ignored, documented.
        assert scrub_pii("a@b.co", ["contact_email"], families=["jwt"], salt="") == (
            _email_token("a@b.co")
        )
        assert scrub_pii("a@b.co", ["contact_email"], families=["jwt"]) == scrub_pii(
            "a@b.co", ["contact_email"]
        )

    def test_invalid_families_still_raise_when_api_keys_is_inactive(self) -> None:
        # The validation is at the argument boundary, never late: an
        # unknown name or an empty selection raises even though the knob
        # would have been ignored — the closed-set discipline holds
        # wherever the parameter is spelled.
        with pytest.raises(ValueError, match="must be one of"):
            scrub_pii("a@b.co", ["contact_email"], families=["nope"])
        with pytest.raises(ValueError, match="selects no key families"):
            scrub_pii("a@b.co", ["contact_email"], families=[])

    def test_a_bare_string_is_not_a_families_sequence(self) -> None:
        # The same sequence boundary as rules=: a bare string is a
        # TypeError, never an iterated character list.
        with pytest.raises(TypeError):
            scrub_pii("a@b.co", families="jwt")  # type: ignore[arg-type]

    def test_a_tuple_is_accepted_like_a_list(self) -> None:
        assert scrub_pii(_JWT, ["api_keys"], families=("jwt",), salt="") == (
            _key_token("Bearer", _JWT)
        )

    def test_a_set_is_not_a_families_sequence(self) -> None:
        # The same sequence boundary as rules=: a set is a TypeError
        # (symmetric with the rules= pin).
        with pytest.raises(TypeError):
            scrub_pii("a@b.co", families={"jwt"})  # type: ignore[arg-type]

    def test_non_string_family_elements_are_type_errors(self) -> None:
        # Element-wise extraction: an int, None, or bytes element is a
        # TypeError, never a silent skip or a str() coercion.
        for bad in (["jwt", 42], ["jwt", None], [b"jwt"]):
            with pytest.raises(TypeError):
                scrub_pii("a@b.co", families=bad)  # type: ignore[list-item]

    def test_a_surrogate_family_name_is_refused(self) -> None:
        # Lone surrogates never reach the closed-set compare: the str
        # extraction refuses them with UnicodeEncodeError first (the
        # crate-wide str contract, same as a surrogate salt).
        with pytest.raises(UnicodeEncodeError):
            scrub_pii("a@b.co", families=["\ud800"])

    def test_empty_rules_is_identity_regardless_of_families(self) -> None:
        # rules=[] is the identity even with a valid selection — and the
        # boundary validation still runs first (an unknown name raises
        # before the identity short-circuits).
        text = "a@b.co " + _OPENAI
        assert scrub_pii(text, [], families=["jwt"], salt="") is text
        with pytest.raises(ValueError, match="must be one of"):
            scrub_pii(text, [], families=["nope"])

    def test_the_mask_meets_the_fall_through(self) -> None:
        # The longest-first discipline crossed with the selection: the
        # mask is consulted AFTER the winning family is determined —
        # a one-under sk-ant- tail falls through to sk- FIRST, then the
        # mask decides.
        short = "sk-ant-" + _key_tail(19)
        # Anthropic selected, openai not: the fall-through winner is
        # sk- (unselected) — detected, preserved whole, counted.
        rep = scrub_pii_report(short, ["api_keys"], families=["anthropic"], salt="")
        assert rep["text"] == short
        assert rep["redacted"] == {}
        assert rep["skipped"] == {"openai": 1}
        # Openai selected: the same short key scrubs as generic sk-.
        assert scrub_pii(short, ["api_keys"], families=["openai"], salt="") == (
            _key_token("sk-", short)
        )
        # Both selected: still the generic prefix (the Anthropic grammar
        # never held).
        assert scrub_pii(short, ["api_keys"], families=["openai", "anthropic"], salt="") == (
            _key_token("sk-", short)
        )
        # The other side: wd- has no fall-through to w- (the prefixes
        # disagree at the second char), so one under stays one under —
        # no detection, no skip, the identity object.
        wd_short = "wd-" + _key_tail(42)
        assert scrub_pii(wd_short, ["api_keys"], families=["minted"], salt="") is wd_short
        rep = scrub_pii_report(wd_short, ["api_keys"], families=["minted"], salt="")
        assert rep == {"text": wd_short, "redacted": {}, "skipped": {}, "spans": []}

    def test_a_preserved_span_is_the_identity_object(self) -> None:
        # The zero-alloc discipline extends to the skipped path: a
        # detected-but-unselected match passes its bytes through
        # untouched, so the call returns the original object.
        assert scrub_pii(_JWT, ["api_keys"], families=["openai"], salt="") is _JWT
        assert scrub_pii(_OPENAI, ["api_keys"], families=["jwt"], salt="") is _OPENAI

    @pytest.mark.parametrize("family", [f for f in KEY_FAMILIES])
    def test_every_single_family_selection_round(self, family: str) -> None:
        # The mask-bit wiring, every family: selecting exactly one
        # family scrubs every vector of that family and preserves every
        # other family's vectors whole (a bit swap between two families
        # reddens here, not as a parity mystery).
        own = [key for key, prefix in _KEY_VECTORS if _PREFIX_FAMILY[prefix] == family]
        assert own, family
        for key in own:
            assert scrub_pii(key, ["api_keys"], families=[family], salt="") == (
                _key_token(_family_token_prefix(family, key), key)
            ), (family, key)
        for key, prefix in _KEY_VECTORS:
            if _PREFIX_FAMILY[prefix] != family:
                assert scrub_pii(key, ["api_keys"], families=[family], salt="") == key, (
                    family,
                    key,
                )

    def test_the_new_families_scrub_verbatim_prefixes(self) -> None:
        # The five new families, end to end through the families= lens:
        # each selected alone scrubs with its verbatim prefix, and all
        # five fire under the default selection.
        pem = _pem_block("EC")
        azure = "AccountKey=" + _azure_tail(44)
        xai = "xai-" + _key_tail(20)
        gcp = "ya29." + _key_tail(20)
        for key, prefix, family in (
            (_AKIA, "AKIA", "aws"),
            (xai, "xai-", "xai"),
            (gcp, "ya29.", "gcp_oauth"),
            (pem, "PEM", "pem"),
            (azure, "AccountKey=", "azure"),
        ):
            assert scrub_pii(key, ["api_keys"], families=[family], salt="") == (
                _key_token(prefix, key)
            ), family
            assert scrub_pii(key, salt="") == _key_token(prefix, key), family


_REPORT_CONTACT_SALT = "tors/scrub_pii/v1"


def _family_token_prefix(family: str, matched: str) -> str:
    """The token's verbatim family prefix for one matched key: the
    matched head for the longest-first table families, the constant for
    the marker/span families. The test-side transcription of the
    scanner's own prefix table (the file's third-transcription
    discipline: hashlib digests, hand-spelled prefixes)."""
    table = {
        "anthropic": ("sk-ant-",),
        "google": ("AIza",),
        "fireworks": ("fw-", "fw_"),
        "modal": ("ak-", "wk-"),
        "github": ("github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
        "gitlab": (
            "glpat-",
            "glagent-",
            "glsoat-",
            "glrtr-",
            "glcbt-",
            "glptt-",
            "glimt-",
            "gloas-",
            "glft-",
            "gldt-",
            "glrt-",
            "glwt-",
            "glffct-",
            "_gitlab_session=",
        ),
        "minted": ("azxdev_", "wd-", "w-", "wa-", "cn-"),
        "jwt": ("Bearer",),
        "aws": (),
        "xai": ("xai-",),
        "gcp_oauth": ("ya29.",),
        "pem": (),
        "azure": ("AccountKey=",),
        "airtable": ("pat",),
        "sendgrid": ("SG.",),
        "webhook_secret": ("whsec_", "whsk_"),
        "huggingface": ("hf_",),
        "groq": ("gsk_",),
        "npm": ("npm_",),
        "pypi": ("pypi-AgE",),
        "slack": ("xoxb",),
        "stripe": ("sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_", "pk_test_"),
    }
    if family == "openai":
        for prefix in ("sk-svcacct-", "sk-proj-", "sk-"):
            if matched.startswith(prefix):
                return prefix
        raise AssertionError(f"no openai head in {matched!r}")
    if family == "aws":
        # Non-tautological: the head is asserted from the input, never
        # mirrored from the implementation (a wrong-head token must fail
        # here, not agree).
        assert matched.startswith(("AKIA", "ASIA", "A3T")) != matched.startswith(
            ("AGPA", "AIDA", "AIPA", "ANPA", "ANVA", "AROA")
        ), matched
        if matched.startswith(("AKIA", "ASIA")):
            return "AKIA" if matched.startswith("AKIA") else "ASIA"
        for head in ("A3T", "AGPA", "AIDA", "AIPA", "ANPA", "ANVA", "AROA"):
            if matched.startswith(head):
                return head
        raise AssertionError(f"no aws head in {matched!r}")
    if family == "pem":
        return "PEM"
    for prefix in table[family]:
        if matched.startswith(prefix):
            return prefix
    raise AssertionError(f"no {family} head in {matched!r}")


# The structured rules' report type → token prefix, the non-secret head
# every structured token carries (`credit_card` → `cc`, and kin).
_STRUCTURED_TOKEN_PREFIXES = {
    "iban": "iban",
    "credit_card": "cc",
    "us_ssn": "ssn",
    "ipv4": "ipv4",
}


def _structured_token(prefix: str, match: str, salt: str = "") -> str:
    return f"{prefix}~{_hex12(salt + match)}"


def _reconstruct(text: str, spans: list[dict[str, object]], salt: str) -> str:
    """Rebuild the scrubbed output from the input, the report's spans,
    and the digest construction — the strong invariant, pinned: the
    walk below must reproduce ``report["text"]`` byte-exactly. Spans are
    consumed in start order; these shapes need more than a blind splice,
    each the offset map's exact contract:

    - a ``contact_email`` span that starts exactly where the preceding
      ``api_keys`` span ended consumed that key token's digest hex as its
      local part (the keys-before-email corner): the digest is over
      ``hex12 + input[span]``, the hex re-derived from the key match.
    - an ``api_keys`` span overlapped by a preceding email or structured
      span (the later match flowed into the key token's verbatim head):
      the key contributes its token's REMNANT — the head the later pass
      ate is gone, only ``token[offset:]`` survives.
    - a ``contact_phone`` or structured span inside a preceding email
      span (the domain spelled a number or address): the later token
      replaces the affine substring of the staged email token, not a
      frontier slice.
    - any other structured span (``iban``/``credit_card``/``us_ssn``/
      ``ipv4``): the token is its own prefix plus the digest of the input
      span — nothing verbatim, so the splice is a plain substitution.
    """
    # The discipline first: spans live inside the input, ordered by
    # start — a map_back bug emitting out-of-range or unordered spans
    # must fail here, never slice-and-agree below.
    assert all(
        isinstance(s["start"], int)
        and isinstance(s["end"], int)
        and 0 <= s["start"] <= s["end"] <= len(text)
        for s in spans
    ), spans
    assert [s["start"] for s in spans] == sorted(s["start"] for s in spans), spans
    # Pieces in emission order: passthrough slices and tokens (the
    # tokens mutable in place, so the affine-nesting corner's replace
    # lands in the final join). email_pieces tracks every staged email
    # span for the remnant branch (a nested later-pass span may come
    # between the overlapping email and the key, so `prev` is not
    # reliable there).
    # key_spans lets the email branch truncate a head it ate from a
    # LATER key token (the match ran past the span text's end).
    pieces: list[list[object]] = []
    email_pieces: list[tuple[int, int]] = []
    structured_spans: list[tuple[int, int]] = []
    key_spans: list[tuple[int, int, str]] = [
        (s["start"], s["end"], s["type"])
        for s in spans
        if isinstance(s["type"], str) and s["type"].startswith("api_keys:")
    ]
    frontier = 0
    prev: dict[str, object] | None = None
    for span in spans:
        typ = span["type"]
        assert isinstance(typ, str)
        start = span["start"]
        end = span["end"]
        assert isinstance(start, int) and isinstance(end, int)
        assert start >= 0 and end >= start
        if start > frontier:
            pieces.append(["text", text[frontier:start]])
            frontier = start
        if typ == "contact_email":
            # Email spans never overlap a processed span (stage-2
            # matches are disjoint and the map is monotone); the corners
            # touch at most — an overlap here is a span bug, fail loud.
            assert start >= frontier, (span, prev)
            # ...nor start inside a key span (walk-backs never land
            # inside a token's head).
            assert not any(ks < start < ke for (ks, ke, _) in key_spans), (span, key_spans)
            core = text[start:end]
            # Head overlap: the match may have run into a LATER key
            # token's verbatim head (BackMap maps the `~`-slot end
            # affinely to the head end, so the span text is exactly what
            # the match ate). At most one key span can overlap (a match
            # never spans a token's `~`); a legacy overstatement end
            # (span end clamped to the key end) truncates to the head.
            for ks, ke, _ktyp in key_spans:
                if start < ks < end:
                    assert end <= ke, (span, ks, ke)
                    if end == ke:
                        fam = _ktyp[len("api_keys:") :]
                        core = text[start:ks] + _family_token_prefix(fam, text[ks:ke])
                    break
        if (
            typ == "contact_email"
            and prev is not None
            and isinstance(prev["type"], str)
            and prev["type"].startswith("api_keys:")
            and prev["end"] == start
        ):
            # The hex-consumption corner: the match was
            # hex12 + the input suffix; the hex is the preceding key
            # token's digest half, re-derived here — and the staged key
            # token loses its eaten hex half (only its head survives).
            assert isinstance(prev["start"], int)
            key_match = text[prev["start"] : prev["end"]]
            matched = _hex12(salt + key_match) + core
            _local, sep, domain = matched.partition("@")
            assert sep, (span, matched)
            token = f"@{domain}~{_hex12(salt + matched)}"
            assert pieces and pieces[-1][0] == "token"
            staged_token = pieces[-1][4]
            assert isinstance(staged_token, str)
            pieces[-1][4] = staged_token[: staged_token.index("~") + 1]
        elif typ == "contact_email":
            matched = core
            _local, sep, domain = matched.partition("@")
            assert sep, (span, matched)
            token = f"@{domain}~{_hex12(salt + matched)}"
        elif (typ == "contact_phone" or typ in _STRUCTURED_TOKEN_PREFIXES) and start < frontier:
            # The affine-nesting corner: the number/address lived inside
            # the preceding email token's verbatim domain half — replace
            # the corresponding substring of the staged token in place.
            # The offset is in ORIGINAL token coordinates; the piece's
            # shift carries earlier nested replaces in the same domain.
            assert pieces and pieces[-1][0] == "token" and pieces[-1][1] == "contact_email"
            assert len(pieces[-1]) == 6
            _, _, sstart, send, stoken, shift = pieces[-1]
            assert isinstance(sstart, int) and isinstance(send, int)
            assert isinstance(stoken, str) and isinstance(shift, int)
            at = text[sstart:send].index("@") + sstart
            assert at < start
            off = start - at
            matched = text[start:end]
            if typ == "contact_phone":
                token = _phone_token(matched, salt)
            else:
                token = _structured_token(_STRUCTURED_TOKEN_PREFIXES[typ], matched, salt)
            assert stoken[off + shift : off + shift + (end - start)] == matched
            pieces[-1][4] = stoken[: off + shift] + token + stoken[off + shift + (end - start) :]
            pieces[-1][5] = shift + len(token) - (end - start)
            prev = span
            continue
        elif typ == "contact_phone":
            matched = text[start:end]
            token = _phone_token(matched, salt)
        elif typ in _STRUCTURED_TOKEN_PREFIXES:
            # The structured rules keep nothing verbatim: the token is
            # `<prefix>~<digest of its own input span>`.
            token = f"{_STRUCTURED_TOKEN_PREFIXES[typ]}~{_hex12(salt + text[start:end])}"
        else:
            assert typ.startswith("api_keys:")
            family = typ[len("api_keys:") :]
            matched = text[start:end]
            prefix = _family_token_prefix(family, matched)
            token = f"{prefix}~{_hex12(salt + matched)}"
            if start < frontier:
                # A later pass ate this key token's verbatim head. Find
                # the overlap by coordinates, not by `prev` (a nested
                # replacement may sit between them). Email is the stage-2
                # overlap; a grouped IBAN can also eat an AWS head in
                # stage 3. Anything else is a span bug, fail loud.
                overlapped = [e for e in email_pieces if e[0] <= start < e[1]]
                if len(overlapped) == 1:
                    overlap_end = overlapped[0][1]
                else:
                    structured = [e for e in structured_spans if e[0] <= start < e[1]]
                    assert len(structured) == 1, (span, email_pieces, structured_spans)
                    overlap_end = structured[0][1]
                # Only the token's remnant survives past the later splice.
                offset = overlap_end - start if overlap_end < end else len(prefix)
                token = token[offset:]
                pieces.append(["token", typ, start, end, token, 0])
                frontier = end
                prev = span
                continue
        pieces.append(["token", typ, start, end, token, 0])
        if typ == "contact_email":
            email_pieces.append((start, end))
        elif typ in _STRUCTURED_TOKEN_PREFIXES:
            structured_spans.append((start, end))
        frontier = end
        prev = span
    pieces.append(["text", text[frontier:]])
    return "".join(p[1] if p[0] == "text" else p[4] for p in pieces)


class TestScrubPiiReport:
    """``tors.scrub_pii_report``: the same scrub under the same single
    detach, plus the accounting — per-rule and per-family redacted
    counts, the skipped (detected-but-preserved) families, and the
    input-coordinate spans. The ``"text"`` field is the scrubbed string
    itself (``report["text"] == scrub_pii(...)`` for the same arguments,
    the consistency the fuzz target asserts byte-exact in Rust)."""

    def test_the_dict_shape_on_a_composed_excerpt(self) -> None:
        key2 = "sk-proj-" + _key_tail(48)
        text = f"a@b.co {_OPENAI} {key2} {_JWT}"
        rep = scrub_pii_report(text, salt="")
        assert rep["text"] == scrub_pii(text, salt="")
        assert rep["redacted"] == {"contact_email": 1, "api_keys": 3, "openai": 2, "jwt": 1}
        assert rep["skipped"] == {}
        email_end = len("a@b.co")
        key1_start = email_end + 1
        key1_end = key1_start + len(_OPENAI)
        key2_start = key1_end + 1
        key2_end = key2_start + len(key2)
        jwt_start = key2_end + 1
        jwt_end = jwt_start + len(_JWT)
        assert rep["spans"] == [
            {"type": "contact_email", "start": 0, "end": email_end},
            {"type": "api_keys:openai", "start": key1_start, "end": key1_end},
            {"type": "api_keys:openai", "start": key2_start, "end": key2_end},
            {"type": "api_keys:jwt", "start": jwt_start, "end": jwt_end},
        ]
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_empty_input_is_the_empty_report(self) -> None:
        assert scrub_pii_report("") == {
            "text": "",
            "redacted": {},
            "skipped": {},
            "spans": [],
        }

    def test_no_match_is_an_empty_accounting(self) -> None:
        text = "read 4096 bytes across 3 pages in 1200 ms"
        rep = scrub_pii_report(text, salt="")
        assert rep == {"text": text, "redacted": {}, "skipped": {}, "spans": []}

    def test_empty_rules_is_an_empty_accounting(self) -> None:
        # rules=[] runs no pass: empty accounting even over key-bearing
        # text (and the families knob validates first, as in scrub_pii).
        text = f"a@b.co {_OPENAI}"
        rep = scrub_pii_report(text, [], salt="", families=["jwt"])
        assert rep == {"text": text, "redacted": {}, "skipped": {}, "spans": []}
        with pytest.raises(ValueError, match="must be one of"):
            scrub_pii_report(text, [], families=["nope"])

    def test_skipped_names_the_preserved_families(self) -> None:
        # The "we preserved a JWT, log it separately" signal: families
        # NOT in the active selection that would have matched anyway —
        # detection runs, redaction does not.
        text = f"{_JWT} {_OPENAI}"
        families = [f for f in KEY_FAMILIES if f != "jwt"]
        rep = scrub_pii_report(text, families=families, salt="")
        assert rep["text"] == f"{_JWT} {_key_token('sk-', _OPENAI)}"
        assert rep["redacted"] == {"api_keys": 1, "openai": 1}
        assert rep["skipped"] == {"jwt": 1}
        assert rep["spans"] == [
            {
                "type": "api_keys:openai",
                "start": len(_JWT) + 1,
                "end": len(_JWT) + 1 + len(_OPENAI),
            }
        ]
        # ...and skipped is always {} when families=None, even with keys
        # present (nothing was preserved on purpose).
        full = scrub_pii_report(text, salt="")
        assert full["skipped"] == {}
        assert full["redacted"] == {"api_keys": 2, "openai": 1, "jwt": 1}

    def test_a_single_family_reports_its_own_counts(self) -> None:
        text = f"{_JWT} {_OPENAI}"
        rep = scrub_pii_report(text, ["api_keys"], families=["jwt"], salt="")
        assert rep["text"] == f"{_key_token('Bearer', _JWT)} {_OPENAI}"
        assert rep["redacted"] == {"api_keys": 1, "jwt": 1}
        assert rep["skipped"] == {"openai": 1}
        assert rep["spans"] == [{"type": "api_keys:jwt", "start": 0, "end": len(_JWT)}]

    def test_spans_are_codepoint_indices_into_the_input(self) -> None:
        # A two-byte é and a four-byte emoji precede the key: byte
        # offsets would overshoot, codepoint indices slice the str
        # exactly (the reconstruction below indexes the str, so it pins
        # the units).
        text = "caf\u00e9 \U0001f600 " + _OPENAI
        rep = scrub_pii_report(text, salt="")
        assert len(rep["spans"]) == 1
        span = rep["spans"][0]
        assert span["type"] == "api_keys:openai"
        assert text[span["start"] : span["end"]] == _OPENAI
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_codepoint_indices_cover_email_and_phone_spans(self) -> None:
        # The byte-to-codepoint walk is per-pass, not per-rule: an email
        # after non-ASCII and a phone after an emoji must slice exactly
        # too.
        for text, match in (
            ("caf\u00e9 a@b.co", "a@b.co"),
            ("\U0001f600 415-555-2671", "415-555-2671"),
        ):
            rep = scrub_pii_report(text, salt="")
            assert len(rep["spans"]) == 1
            span = rep["spans"][0]
            assert text[span["start"] : span["end"]] == match
            assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_an_email_eating_a_key_head_with_a_number_in_its_domain(self) -> None:
        # The three-deep corner hypothesis found: the email's domain run
        # flows into a key token's verbatim head (overlapping the key
        # span) while the domain ALSO spells a number (a nested phone
        # span sorts between them) — the remnant branch must find the
        # overlapping email by coordinates, not by recency.
        key = "sk-" + _key_tail(48)
        text = "user@555.1234567.co." + key
        rep = scrub_pii_report(text, salt="")
        assert rep["spans"] == [
            {"type": "contact_email", "start": 0, "end": 22},
            {"type": "contact_phone", "start": 5, "end": 16},
            {"type": "api_keys:openai", "start": 20, "end": len(text)},
        ]
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_an_email_eating_a_whole_key_head_pins_the_truncation_corner(self) -> None:
        # The email's domain run flows into a key token's verbatim head
        # up to the `~`: the span end maps affinely to the head end, so
        # the span text is exactly what the match ate.
        key = "AIza" + _key_tail(35)
        text = "a@b.co." + key
        rep = scrub_pii_report(text, salt="")
        assert rep["spans"] == [
            {"type": "contact_email", "start": 0, "end": 11},
            {"type": "api_keys:google", "start": 7, "end": len(text)},
        ]
        assert text[0:11] == "a@b.co.AIza"
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_two_numbers_in_one_domain_fire_the_shift_path(self) -> None:
        # Two domestic runs inside one email token's domain: the second
        # affine replace lands on the shifted staged token (the helper's
        # shift path — and the report's — fires only here).
        text = "user@555.1234567g890-123-4567.co"
        rep = scrub_pii_report(text, salt="")
        assert rep["spans"] == [
            {"type": "contact_email", "start": 0, "end": len(text)},
            {"type": "contact_phone", "start": 5, "end": 16},
            {"type": "contact_phone", "start": 17, "end": 29},
        ]
        assert text[5:16] == "555.1234567"
        assert text[17:29] == "890-123-4567"
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_the_offset_map_survives_all_three_passes(self) -> None:
        # The later passes run on later stages: a phone number AFTER a
        # scrubbed key shifts in stage coordinates, and an email after a
        # key token sits in stage material — both spans must name the
        # INPUT positions, pinned literally.
        key = "fw-" + _key_tail(48)
        phone = "415-555-2671"
        email = "a@b.co"
        text = f"{key} {phone} {email}"
        rep = scrub_pii_report(text, salt="")
        key_end = len(key)
        phone_start = key_end + 1
        phone_end = phone_start + len(phone)
        email_start = phone_end + 1
        assert rep["spans"] == [
            {"type": "api_keys:fireworks", "start": 0, "end": key_end},
            {"type": "contact_phone", "start": phone_start, "end": phone_end},
            {"type": "contact_email", "start": email_start, "end": len(text)},
        ]
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_a_key_shaped_local_part_pins_the_hex_consumption_corner(self) -> None:
        # The keys-before-email corner: the keys pass eats the key-shaped
        # local part, and the email pass fires on hex12@domain — a match
        # that BEGAN inside the key token's digest. The offset map
        # records it from the token's input end (the first position whose
        # material is real input), and the reconstruction re-derives the
        # consumed hex from the preceding key span.
        text = _OPENAI + "@x.co"
        rep = scrub_pii_report(text, salt="")
        assert rep["redacted"] == {"contact_email": 1, "api_keys": 1, "openai": 1}
        assert rep["skipped"] == {}
        assert rep["spans"] == [
            {"type": "api_keys:openai", "start": 0, "end": len(_OPENAI)},
            {"type": "contact_email", "start": len(_OPENAI), "end": len(text)},
        ]
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_an_email_domain_that_spells_a_number_pins_the_affine_corner(self) -> None:
        # The phone pass re-tokens the domestic shape the email token's
        # verbatim DOMAIN spelled: the phone span maps back through the
        # token's verbatim head to the input's own domain digits.
        text = "user@555.1234567.co"
        rep = scrub_pii_report(text, salt="")
        assert rep["spans"] == [
            {"type": "contact_email", "start": 0, "end": len(text)},
            {"type": "contact_phone", "start": 5, "end": 16},
        ]
        assert text[5:16] == "555.1234567"
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_report_text_matches_scrub_pii_for_every_rule_lane(self) -> None:
        # The consistency contract, per lane: the report's text is the
        # scrub's output for the same arguments (the fuzz target asserts
        # the same in Rust, byte-exact, over arbitrary input), and the
        # spans reconstruct it.
        key = "sk-proj-415-555-2671" + _key_tail(20)
        text = (
            f"a@b.co +14155552671 {key} {_JWT} "
            "4111-1111-1111-1111 123-45-6789 192.168.0.1"
        )
        for rules in (
            None,
            ["api_keys"],
            ["contact_email"],
            ["contact_phone"],
            [],
            PII_RULES_STRUCTURED,
            ["credit_card", "ipv4"],
            PII_RULES_ALL,
        ):
            for families in (None, ["jwt"], [f for f in KEY_FAMILIES if f != "jwt"]):
                rep = scrub_pii_report(text, rules, salt="", families=families)
                assert rep["text"] == scrub_pii(text, rules, salt="", families=families)
                assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_salt_semantics_flow_through_the_report(self) -> None:
        # An explicit salt salts every rule alike; None resolves to the
        # one unified default tag — pinned through the report's tokens,
        # with the reconstruction carrying the salt.
        text = f"a@b.co {_OPENAI}"
        site = scrub_pii_report(text, salt="site")
        assert site["text"] == (
            f"@b.co~{_hex12('site' + 'a@b.co')} {_key_token('sk-', _OPENAI, salt='site')}"
        )
        assert _reconstruct(text, site["spans"], "site") == site["text"]
        defaulted = scrub_pii_report(text)
        assert defaulted["text"] == (
            f"@b.co~{_hex12(_REPORT_CONTACT_SALT + 'a@b.co')} "
            f"sk-~{_hex12(_REPORT_CONTACT_SALT + _OPENAI)}"
        )
        assert (
            _reconstruct(text, defaulted["spans"], _REPORT_CONTACT_SALT)
            == defaulted["text"]
        )

    def test_rules_subsets_scope_the_accounting(self) -> None:
        text = f"a@b.co +14155552671 {_OPENAI}"
        keys_only = scrub_pii_report(text, ["api_keys"], salt="")
        assert keys_only["redacted"] == {"api_keys": 1, "openai": 1}
        assert keys_only["skipped"] == {}
        assert [s["type"] for s in keys_only["spans"]] == ["api_keys:openai"]
        email_only = scrub_pii_report(text, ["contact_email"], salt="", families=["jwt"])
        assert email_only["redacted"] == {"contact_email": 1}
        assert email_only["skipped"] == {}
        assert [s["type"] for s in email_only["spans"]] == ["contact_email"]
        phone_only = scrub_pii_report(text, ["contact_phone"], salt="")
        assert phone_only["redacted"] == {"contact_phone": 1}
        assert phone_only["skipped"] == {}
        assert [s["type"] for s in phone_only["spans"]] == ["contact_phone"]
        assert _reconstruct(text, phone_only["spans"], "") == phone_only["text"]

    def test_two_skips_of_one_family_count_together(self) -> None:
        anthropic = "sk-ant-api03-" + _key_tail(95)
        text = f"{_JWT} {_JWT} {anthropic}"
        rep = scrub_pii_report(text, ["api_keys"], families=["anthropic"], salt="")
        assert rep["text"] == f"{_JWT} {_JWT} {_key_token('sk-ant-', anthropic)}"
        assert rep["redacted"] == {"api_keys": 1, "anthropic": 1}
        assert rep["skipped"] == {"jwt": 2}

    def test_a_mutated_span_breaks_the_reconstruction(self) -> None:
        # The oracle's teeth (the pyi-guard pattern): shifting a span's
        # start by one must NOT reconstruct — a helper that agrees with
        # wrong spans is decoration.
        text = f"a@b.co {_OPENAI}"
        rep = scrub_pii_report(text, salt="")
        assert _reconstruct(text, rep["spans"], "") == rep["text"]
        mutated = [dict(s) for s in rep["spans"]]
        mutated[0] = {**mutated[0], "start": mutated[0]["start"] + 1}
        assert _reconstruct(text, mutated, "") != rep["text"]
        mutated = [dict(s) for s in rep["spans"]]
        mutated[1] = {**mutated[1], "end": mutated[1]["end"] - 1}
        assert _reconstruct(text, mutated, "") != rep["text"]
        # Dropped spans and swapped types break it too (the oracle
        # checks presence and kind, not just coordinates).
        assert _reconstruct(text, rep["spans"][:-1], "") != rep["text"]
        swapped = [dict(s) for s in rep["spans"]]
        swapped[1] = {**swapped[1], "type": "contact_email"}
        with pytest.raises(AssertionError):
            _reconstruct(text, swapped, "")

    def test_reconstruction_holds_over_composed_excerpts(self) -> None:
        # The strong invariant over realistic compositions: keys (every
        # family), contacts, and separators in both orders — the splices
        # plus the digest construction reproduce the report's text.
        pieces = [v[0] for v in _KEY_VECTORS]
        contacts = ["a@b.co", "user@555.1234567.co", "+14155552671", "415-555-2671"]
        seps = [" ", "\n", ", ", " | ", "rotated ", "leaked ", "! "]
        texts = [f"{a}{s}{b}" for a in pieces for b in contacts for s in seps[:3]] + [
            f"{c}{s}{k}" for c in contacts for k in pieces for s in seps[:3]
        ]
        for text in texts:
            rep = scrub_pii_report(text, salt="")
            assert _reconstruct(text, rep["spans"], "") == rep["text"], text
            assert rep["text"] == scrub_pii(text, salt=""), text

    @given(
        pieces=st.lists(
            st.sampled_from(
                [v[0] for v in _KEY_VECTORS]
                + [
                    "a@b.co",
                    "user@555.1234567.co",
                    "user@555.1234567g890-123-4567.co",
                    "+14155552671",
                    "415-555-2671",
                    " ",
                    "\n",
                    ",",
                    ".",
                    "!",
                    "-",
                    "~",
                    "x",
                    "9",
                    "@",
                    "Bearer ",
                    "-----BEGIN ",
                    "glued",
                ]
            ),
            max_size=10,
        )
    )
    @settings(max_examples=100)
    def test_reconstruction_holds_over_glued_compositions(self, pieces: list[str]) -> None:
        # The adversarial spelling of the invariant: keys glued to
        # contacts and to each other with zero or one separator — the
        # zero-gap hex corner, mid-token cuts, and maximal tails all
        # compose here, and the reconstruction must still reproduce the
        # report's text exactly.
        text = "".join(pieces)
        rep = scrub_pii_report(text, salt="")
        assert rep["text"] == scrub_pii(text, salt="")
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_report_spans_over_adversarial_pem_shapes(self) -> None:
        # Multibyte PEM body bytes, a skipped non-ASCII-word END, and nested
        # markers flowing through the report's span-dict closure. Spans are
        # codepoint indices into the input (é世 is two codepoints, five UTF-8
        # bytes), and the reconstruction must hold.
        text = (
            "-----BEGIN RSA PRIVATE KEY-----é世\n"
            "-----END R\u00e9S PRIVATE KEY-----\n"
            "-----END RSA PRIVATE KEY-----"
        )
        rep = scrub_pii_report(text, salt="")
        assert rep["text"] == scrub_pii(text, salt="")
        assert rep["redacted"] == {"api_keys": 1, "pem": 1}
        assert rep["skipped"] == {}
        assert rep["spans"] == [{"type": "api_keys:pem", "start": 0, "end": len(text)}]
        assert _reconstruct(text, rep["spans"], "") == rep["text"]
        # Two CRLF-separated blocks: two spans in start order, the \r\n
        # between them surviving as input material.
        block = "-----BEGIN EC PRIVATE KEY-----\r\nMIIEpA\r\n-----END EC PRIVATE KEY-----"
        text = f"{block}\r\n{block}"
        rep = scrub_pii_report(text, salt="")
        assert rep["text"] == scrub_pii(text, salt="")
        assert rep["redacted"] == {"api_keys": 2, "pem": 2}
        assert rep["spans"] == [
            {"type": "api_keys:pem", "start": 0, "end": len(block)},
            {"type": "api_keys:pem", "start": len(block) + 2, "end": len(text)},
        ]
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    @given(
        pieces=st.lists(
            st.sampled_from(
                [v[0] for v in _KEY_VECTORS]
                + [
                    "a@b.co",
                    "+14155552671",
                    "415-555-2671",
                    " ",
                    "\n",
                    ",",
                    ".",
                    "~",
                    "-",
                    "@",
                ]
            ),
            max_size=8,
        ),
        families=st.sampled_from(
            [
                None,
                ["jwt"],
                ["aws"],
                ["openai", "aws"],
                [f for f in KEY_FAMILIES if f != "jwt"],
            ]
        ),
    )
    @settings(max_examples=100)
    def test_reconstruction_holds_under_family_selection(
        self, pieces: list[str], families: list[str] | None
    ) -> None:
        # The selection matrix, structured-random: unselected families
        # spend whole and count skipped (never re-scanned inside), and
        # the reconstruction still reproduces the report's text — with
        # the lane's single salt the selection does not disturb.
        text = "".join(pieces)
        rep = scrub_pii_report(text, salt="", families=families)
        assert rep["text"] == scrub_pii(text, salt="", families=families)
        assert _reconstruct(text, rep["spans"], "") == rep["text"]
        if families is None:
            assert rep["skipped"] == {}
        selected = set(KEY_FAMILIES if families is None else families)
        for span in rep["spans"]:
            assert isinstance(span["type"], str)
            if span["type"].startswith("api_keys:"):
                assert span["type"][len("api_keys:") :] in selected, span
        for skipped_family in rep["skipped"]:
            assert skipped_family not in selected


class TestNdExhaustive:
    """H1: the Nd table is pinned exhaustively per interpreter, not by
    representatives. Every codepoint the running interpreter calls Nd
    must behave as a digit in the phone grammar (observable through
    ``+``-anchored matches); No/Nl numerics must never do so. Nd
    assignments are append-only across Unicode versions, so the Rust
    table (Unicode 16.0.0) covers every older interpreter's Nd set:
    the assertion is one-directional (interpreter-Nd ⇒ tors-digit), so it
    is stated only where that direction is true."""

    def test_every_interpreter_nd_digit_matches(self) -> None:
        import unicodedata

        def _ucd(version: str) -> tuple[int, ...]:
            return tuple(int(part) for part in version.split("."))

        # Append-only assignment makes an older interpreter's Nd set a subset
        # of the pinned table's, never the reverse: an interpreter newer than
        # the pin calls digits "Nd" that the pin predates, and no grammar change
        # can match them without re-syncing the tables. On UCD 17 that is the
        # ten U+11DE0..U+11DE9 digits, the only Nd codepoints the pinned tables
        # miss. That re-sync is a deliberate version bump — TestOracleUcd and
        # test_word_demote_toolchain_pins are the tripwires that report it — not
        # a regression here.
        if _ucd(unicodedata.unidata_version) > _ucd(SCRUB_PII_ORACLE_UCD):
            pytest.skip(
                f"interpreter UCD {unicodedata.unidata_version} is newer than the "
                f"pinned {SCRUB_PII_ORACLE_UCD}: its newer Nd digits are a table "
                "re-sync, not a grammar regression"
            )

        nds = [chr(i) for i in range(0x110000) if unicodedata.category(chr(i)) == "Nd"]
        assert len(nds) > 600  # sanity: the table is not empty/trivial
        for c in nds:
            text = "+" + c * 8
            out = scrub_pii(text, ["contact_phone"], salt="")
            assert out != text, f"U+{ord(c):04X} is Nd but did not match"

    def test_no_nl_numerics_never_match(self) -> None:
        import unicodedata

        # Representative No/Nl pins (fast) plus an exhaustive sweep that
        # every No/Nl codepoint breaks the digit run ("+12<c>45678" must
        # stay untouched because the run dies at <c>).
        assert scrub_pii("+12\u00b2345678", ["contact_phone"], salt="") == "+12\u00b2345678"
        assert scrub_pii("+12\u216945678", ["contact_phone"], salt="") == "+12\u216945678"
        assert scrub_pii("\uff0b12345678", ["contact_phone"], salt="") == "\uff0b12345678"
        for i in range(0x110000):
            c = chr(i)
            if unicodedata.category(c) in ("No", "Nl"):
                text = "+12" + c + "45678"
                assert scrub_pii(text, ["contact_phone"], salt="") == text, f"U+{i:04X}"


class TestBoundedSequenceExtraction:
    """`rules=`/`families=` never size their argument from `__len__`: pyo3's
    `Option<Vec<String>>` extraction reserved `Vec::with_capacity(__len__())`
    before iterating, so a `Sequence` whose `__len__` lied (2**62) died as a
    `PanicException` (capacity overflow) — `except Exception` cannot catch it. The parameters now
    extract through a bounded manual walk (`bounded_str_list`, the
    `borrow_str_sequence` pattern), and every pre-existing boundary
    behavior is preserved byte-identically: the accepted surface (list,
    tuple, any honest `Sequence`), the refusals (bare `str`, non-
    sequences, non-`str` items), mid-iteration error propagation, and a
    `__len__` that lies LOW (the walk iterates; it never reserves). The
    one behavior change is the bomb's: a sequence yielding past the cap
    (100_000 items) dies as a catchable `ValueError`. The hostile cases
    run in a subprocess: a regression to `PanicException` would otherwise
    kill this runner (it is not an `Exception` subclass) instead of
    failing the cell."""

    @staticmethod
    def _probe(expr: str) -> str:
        done = subprocess.run(
            [sys.executable, "-c", f"import tors\n{expr}"],
            capture_output=True,
            text=True,
            timeout=60.0,
        )
        return f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"

    _LYING_HUGE = (
        "from collections.abc import Sequence\n"
        "class LyingHuge(Sequence):\n"
        "    def __len__(self): return 2**62\n"
        "    def __getitem__(self, i): raise IndexError\n"
    )

    _FLOOD = (
        "from collections.abc import Sequence\n"
        "class Flood(Sequence):\n"
        "    def __len__(self): return 2**62\n"
        "    def __getitem__(self, i):\n"
        "        if i >= 150_000: raise IndexError\n"
        "        return 'api_keys'\n"
    )

    def test_a_len_that_lies_huge_is_never_a_panic(self) -> None:
        # The reported repro, exact: pyo3_runtime.PanicException
        # (capacity overflow), not an Exception subclass. The walk never
        # reads __len__, so the empty yield is just an empty selection.
        done = self._probe(
            self._LYING_HUGE
            + "try:\n"
            "    out = tors.scrub_pii('a@b.co', rules=LyingHuge())\n"
            "    print('OK', out == 'a@b.co')\n"
            "except PanicException as e:\n"
            "    print('PANIC', e)\n"
        )
        assert "PANIC" not in done, f"the bomb is back:\n{done}"
        assert "OK True" in done, f"the honest empty yield broke:\n{done}"

    def test_a_sequence_yielding_past_the_cap_is_a_value_error(self) -> None:
        # The cap (src/py/pii.rs MAX_LIST_ITEMS): past 100_000 yielded
        # items the walk refuses with a catchable ValueError — the
        # content_hash walk cap's discipline — never a PanicException.
        for spelling in (
            "scrub_pii('x', rules=Flood())",
            "scrub_pii('AAAA-BBBB', rules=['api_keys'], families=Flood())",
            "scrub_pii_report('x', rules=Flood())",
            "scrub_pii_report('AAAA-BBBB', rules=['api_keys'], families=Flood())",
        ):
            done = self._probe(
                self._FLOOD
                + "try:\n"
                f"    tors.{spelling}\n"
                "    print('NO RAISE')\n"
                "except ValueError as e:\n"
                "    print('VALUEERROR', 'too many items' in str(e))\n"
            )
            assert "VALUEERROR True" in done, f"{spelling} is not a catchable ValueError:\n{done}"

    def test_a_len_that_lies_low_takes_every_yielded_item(self) -> None:
        # __len__ = 2 while __iter__ yields 5: the walk iterates and never
        # reserves, so all five arrive (the pre-fix extraction's own
        # behavior, pinned so a "trust the prefix length" regression shows
        # here). The yielded names are valid rules; a real key scrubs.
        class LowLen(Sequence):  # type: ignore[type-arg]
            def __len__(self) -> int:
                return 2

            def __getitem__(self, i: int) -> str:
                if i >= 5:
                    raise IndexError
                return "api_keys"

        assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in scrub_pii(
            f"key {_JWT}", LowLen(), salt=""
        )

    def test_a_getitem_raising_mid_iteration_propagates(self) -> None:
        # The pre-fix extraction propagated the Sequence's own error; the
        # walk iterates the same way, so it still does.
        class ExplodesMid(Sequence):  # type: ignore[type-arg]
            def __len__(self) -> int:
                return 3

            def __getitem__(self, i: int) -> str:
                if i == 1:
                    raise RuntimeError("boom mid-iteration")
                if i > 1:
                    raise IndexError
                return "api_keys"

        with pytest.raises(RuntimeError, match="boom mid-iteration"):
            scrub_pii("x", ExplodesMid())  # type: ignore[arg-type]

    def test_the_error_is_never_a_panic_exception_class(self) -> None:
        # The catchable-error-class assertion: every refusal on this
        # boundary is an Exception (ValueError/TypeError), the class
        # `except Exception` catches — PanicException derives straight
        # from BaseException and was the defect's whole point.
        class LyingHuge(Sequence):  # type: ignore[type-arg]
            def __len__(self) -> int:
                return 2**62

            def __getitem__(self, i: int) -> str:
                if i >= 150_000:
                    raise IndexError
                return "api_keys"

        with pytest.raises(ValueError) as exc:
            scrub_pii("x", LyingHuge())  # type: ignore[arg-type]
        assert isinstance(exc.value, Exception)
        assert "too many items" in str(exc.value)


class TestPiiRulePresets:
    """The three exported presets: ``PII_RULES_DEFAULT`` (what
    ``rules=None`` selects), ``PII_RULES_STRUCTURED`` (the four opt-in
    checksum/structurally validated rules alone) and ``PII_RULES_ALL``
    (every rule, in canonical pipeline order) — asserted verbatim, because
    the tuples are the published contract and a caller passes them back as
    ``rules=``."""

    def test_the_default_preset_is_the_published_tuple(self) -> None:
        assert PII_RULES_DEFAULT == ("contact_email", "contact_phone", "api_keys")

    def test_the_structured_preset_is_the_published_tuple(self) -> None:
        assert PII_RULES_STRUCTURED == ("iban", "credit_card", "us_ssn", "ipv4")

    def test_the_all_preset_is_the_published_tuple_in_pipeline_order(self) -> None:
        assert PII_RULES_ALL == (
            "api_keys",
            "contact_email",
            "iban",
            "credit_card",
            "us_ssn",
            "ipv4",
            "contact_phone",
        )

    def test_the_presets_are_the_names_the_parser_accepts(self) -> None:
        # Every published name parses; the ALL tuple is the whole closed
        # set, so a name outside it is refused (the accepted-set message
        # names exactly this tuple).
        for name in PII_RULES_ALL:
            assert scrub_pii("no matches here", [name]) == "no matches here"
        with pytest.raises(ValueError, match="must be one of"):
            scrub_pii("x", ["phone"])

    def test_none_is_the_default_preset_not_every_rule(self) -> None:
        # The domain boundary: the structured rules are opt-in, so the
        # default call leaves a card, an SSN and an address alone.
        for text in (
            "card 4111-1111-1111-1111",
            "ssn 123-45-6789",
            "ip 192.168.0.1",
        ):
            assert scrub_pii(text) == text
        assert scrub_pii("card 4111-1111-1111-1111", PII_RULES_STRUCTURED) != (
            "card 4111-1111-1111-1111"
        )

    def test_a_preset_round_trips_through_rules(self) -> None:
        text = "a@b.co +14155552671 4111-1111-1111-1111"
        # DEFAULT lists the contact rules BEFORE api_keys and still means
        # `rules=None`: the pipeline order is the code's, not the tuple's.
        assert scrub_pii(text, PII_RULES_DEFAULT, salt="") == scrub_pii(text, salt="")
        assert scrub_pii(text, PII_RULES_ALL, salt="") == scrub_pii(
            text, list(PII_RULES_ALL), salt=""
        )
        card = "4111-1111-1111-1111"
        # Caller order is irrelevant inside the structured set too.
        assert scrub_pii(card, PII_RULES_STRUCTURED, salt="") == scrub_pii(
            card, ("ipv4", "us_ssn", "credit_card", "iban"), salt=""
        )


class TestStructuredPiiZoo:
    """The four opt-in structured rules, each validating before it fires:
    ``credit_card`` (ISO/IEC 7812 Luhn), ``us_ssn`` (SSA assignment rules),
    ``iban`` (ISO 13616 country length + MOD-97) and ``ipv4`` (four
    decimal octets). Every rule emits its own non-secret prefix — ``cc``,
    ``ssn``, ``iban``, ``ipv4`` — so the operator can tell WHAT was
    redacted, and every negative is the identity (never a partial
    redaction)."""

    @pytest.mark.parametrize(
        ("rule", "prefix", "text"),
        [
            ("credit_card", "cc", "4111-1111-1111-1111"),
            ("credit_card", "cc", "4111 1111 1111 1111"),
            ("credit_card", "cc", "4111111111111111"),
            ("credit_card", "cc", "4222222222222"),
            ("credit_card", "cc", "378282246310005"),
            ("credit_card", "cc", "4111111111111111110"),
            ("us_ssn", "ssn", "123-45-6789"),
            ("us_ssn", "ssn", "001-01-0001"),
            ("iban", "iban", "DE89 3704 0044 0532 0130 00"),
            ("iban", "iban", "DE89370400440532013000"),
            ("iban", "iban", "GB29 NWBK 6016 1331 9268 19"),
            ("ipv4", "ipv4", "192.168.0.1"),
            ("ipv4", "ipv4", "10.0.0.1"),
            ("ipv4", "ipv4", "255.255.255.255"),
        ],
    )
    def test_each_rule_redacts_with_its_own_prefix(
        self, rule: str, prefix: str, text: str
    ) -> None:
        assert scrub_pii(text, [rule], salt="") == _structured_token(prefix, text)
        # ...and leaves the surrounding prose alone.
        assert scrub_pii(f"see {text} here", [rule], salt="") == (
            f"see {_structured_token(prefix, text)} here"
        )

    @pytest.mark.parametrize(
        ("label", "rule", "text"),
        [
            ("luhn", "credit_card", "4111-1111-1111-1112"),
            ("luhn", "credit_card", "4111111111111112"),
            ("too-short", "credit_card", "411111111111"),
            ("too-long", "credit_card", "41111111111111110000"),
            ("ssn-area-000", "us_ssn", "000-12-3456"),
            ("ssn-area-666", "us_ssn", "666-12-3456"),
            ("ssn-area-900", "us_ssn", "900-12-3456"),
            ("ssn-group-00", "us_ssn", "123-00-6789"),
            ("ssn-serial-0000", "us_ssn", "123-45-0000"),
            ("ssn-embedded", "us_ssn", "4123-45-6789"),
            ("ssn-undashed", "us_ssn", "123456789"),
            ("iban-country", "iban", "ZZ89 3704 0044 0532 0130 00"),
            ("iban-length", "iban", "DE89 3704 0044 0532 0130"),
            ("iban-mod97", "iban", "DE89 3704 0044 0532 0130 01"),
            ("ipv4-range", "ipv4", "256.0.0.1"),
            ("ipv4-embedded", "ipv4", "999.1.2.3.4"),
            ("ipv4-octets", "ipv4", "1.2.3"),
            ("ipv4-dot-start", "ipv4", ".1.2.3.4"),
            ("ipv4-glued", "ipv4", "x256.0.0.1"),
        ],
    )
    def test_the_documented_non_matches_are_the_identity(
        self, label: str, rule: str, text: str
    ) -> None:
        assert scrub_pii(text, [rule], salt="") is text, label

    def test_the_default_salt_is_the_unified_scrub_pii_tag(self) -> None:
        # `salt=None` salts every structured rule with scrub_pii's own
        # default tag — no second, structured-only constant.
        for rule, prefix, text in (
            ("credit_card", "cc", "4111-1111-1111-1111"),
            ("us_ssn", "ssn", "123-45-6789"),
            ("iban", "iban", "DE89 3704 0044 0532 0130 00"),
            ("ipv4", "ipv4", "192.168.0.1"),
        ):
            assert scrub_pii(text, [rule]) == _structured_token(
                prefix, text, "tors/scrub_pii/v1"
            )
            assert scrub_pii(text, [rule]) != _structured_token(prefix, text)

    def test_an_explicit_salt_overrides_every_structured_rule(self) -> None:
        card = "4111-1111-1111-1111"
        ssn = "123-45-6789"
        iban = "DE89 3704 0044 0532 0130 00"
        addr = "192.168.0.1"
        text = f"{card} {ssn} {iban} {addr}"
        assert scrub_pii(text, PII_RULES_STRUCTURED, salt="site") == (
            f"{_structured_token('cc', card, 'site')} "
            f"{_structured_token('ssn', ssn, 'site')} "
            f"{_structured_token('iban', iban, 'site')} "
            f"{_structured_token('ipv4', addr, 'site')}"
        )
        assert scrub_pii(text, PII_RULES_STRUCTURED, salt="") == (
            f"{_structured_token('cc', card)} {_structured_token('ssn', ssn)} "
            f"{_structured_token('iban', iban)} {_structured_token('ipv4', addr)}"
        )

    @pytest.mark.parametrize(
        ("rule", "text"),
        [
            ("credit_card", "4111-1111-1111-1111"),
            ("us_ssn", "123-45-6789"),
            ("iban", "DE89 3704 0044 0532 0130 00"),
            ("ipv4", "192.168.0.1"),
        ],
    )
    def test_each_rule_is_strictly_idempotent(self, rule: str, text: str) -> None:
        once = scrub_pii(text, [rule], salt="")
        assert once != text
        assert scrub_pii(once, [rule], salt="") is once

    def test_a_quad_inside_a_longer_dotted_numeral_still_redacts(self) -> None:
        # The documented safe-direction over-redaction: a complete quad at
        # a clean start is an address even when another dotted part
        # follows, so `.5` survives and the address does not.
        assert scrub_pii("1.2.3.4.5", ["ipv4"], salt="") == (
            f"{_structured_token('ipv4', '1.2.3.4')}.5"
        )

    def test_clustered_candidates_redact_independently(self) -> None:
        text = "4111-1111-1111-1111,123-45-6789;192.168.0.1"
        assert scrub_pii(text, PII_RULES_STRUCTURED, salt="") == (
            f"{_structured_token('cc', '4111-1111-1111-1111')},"
            f"{_structured_token('ssn', '123-45-6789')};"
            f"{_structured_token('ipv4', '192.168.0.1')}"
        )

    def test_a_card_glued_to_a_following_number_keeps_the_card(self) -> None:
        # The maximal digit run is 20 digits; the longest valid group end
        # inside it is the card, so a card followed by a year still
        # redacts instead of leaking whole.
        card = "4111-1111-1111-1111"
        assert scrub_pii(f"{card} 2025", ["credit_card"], salt="") == (
            f"{_structured_token('cc', card)} 2025"
        )

    @pytest.mark.parametrize(
        "text",
        [
            "commit 0f9a4111111111111111b2 merged",
            "VISA4111111111111111",
            "x4111111111111111",
            "4111111111111111a",
            "4111-1111-1111-1111abc",
            "4111111111111111110a",
        ],
    )
    def test_credit_card_rejects_ascii_alphanumeric_neighbors(self, text: str) -> None:
        assert scrub_pii(text, ["credit_card"], salt="") is text
        rep = scrub_pii_report(text, ["credit_card"], salt="")
        assert rep["text"] == text
        assert rep["spans"] == []

    @pytest.mark.parametrize(
        ("text", "card", "expected_template"),
        [
            (
                "Order A123 4111 1111 1111 1111",
                "4111 1111 1111 1111",
                "Order A123 {tok}",
            ),
            (
                "VISA4102 3782 822463 10005",
                "3782 822463 10005",
                "VISA4102 {tok}",
            ),
            (
                "deadbeef-4111-1111-1111-1111-cafe",
                "4111-1111-1111-1111",
                "deadbeef-{tok}-cafe",
            ),
            ("4111 1111 1111 1111 003a", "4111 1111 1111 1111", "{tok} 003a"),
            ("4111 1111 1111 1111 00px", "4111 1111 1111 1111", "{tok} 00px"),
            ("4111 1111 1111 1111 2025", "4111 1111 1111 1111", "{tok} 2025"),
            ("_4111111111111111_bar", "4111111111111111", "_{tok}_bar"),
            ("card_4111-1111-1111-1111_bar", "4111-1111-1111-1111", "card_{tok}_bar"),
            ("卡4111-1111-1111-1111元", "4111-1111-1111-1111", "卡{tok}元"),
            ("4111-1111-1111-1111-abc", "4111-1111-1111-1111", "{tok}-abc"),
        ],
        ids=[
            "spaced-after-an-alnum-token",
            "amex-suffix-after-a-glued-head",
            "dashed-between-hex-groups",
            "glued-letter-tail",
            "glued-hex-tail",
            "clean-year-tail",
            "underscore-bounded",
            "underscore-bounded-dashed",
            "non-ascii-bounded",
            "dashed-then-glued-letters",
        ],
    )
    def test_credit_card_keeps_clean_boundaries_and_earlier_clean_groups(
        self, text: str, card: str, expected_template: str
    ) -> None:
        expected = expected_template.format(tok=_structured_token("cc", card))
        once = scrub_pii(text, ["credit_card"], salt="")
        assert once == expected
        assert scrub_pii(once, ["credit_card"], salt="") is once

    def test_credit_card_longest_clean_candidate_for_19_digit_clean_vs_glued(
        self,
    ) -> None:
        clean = "4111 1111 1111 1111 003"
        glued = "4111 1111 1111 1111 003a"
        prefix = "4111 1111 1111 1111"

        clean_rep = scrub_pii_report(clean, ["credit_card"], salt="")
        assert clean_rep["text"] == _structured_token("cc", clean)
        assert clean_rep["spans"] == [
            {"type": "credit_card", "start": 0, "end": len(clean)}
        ]

        glued_rep = scrub_pii_report(glued, ["credit_card"], salt="")
        assert glued_rep["text"] == f"{_structured_token('cc', prefix)} 003a"
        assert glued_rep["spans"] == [
            {"type": "credit_card", "start": 0, "end": len(prefix)}
        ]
        assert clean_rep["text"] != _structured_token("cc", prefix)


class TestStructuredComposition:
    """Multi-rule composition, the canonical `Addendum 5` §3 order:
    `api_keys` → `contact_email` → the ONE structured pass (`iban` →
    `credit_card` → `us_ssn` → `ipv4`) → `contact_phone`, caller order
    irrelevant."""

    def test_the_structured_preset_leaves_the_shape_rules_alone(self) -> None:
        card = "4111-1111-1111-1111"
        text = f"mail a@b.co or call +14155552671 about {_OPENAI} and {card}"
        assert scrub_pii(text, PII_RULES_STRUCTURED, salt="") == (
            f"mail a@b.co or call +14155552671 about {_OPENAI} and "
            f"{_structured_token('cc', card)}"
        )

    def test_ipv4_scrubs_even_when_the_email_rule_cannot_match(self) -> None:
        addr = "192.168.1.1"
        token = _structured_token("ipv4", addr)
        assert scrub_pii(f"user@{addr}", PII_RULES_ALL, salt="") == f"user@{token}"
        assert scrub_pii(f"user@[{addr}]", PII_RULES_ALL, salt="") == f"user@[{token}]"

    def test_a_card_and_an_ssn_are_not_phone_numbers(self) -> None:
        # With the structured rules enabled both shapes emit their own
        # token and NO phone token or phone count appears — the report is
        # the proof that nothing phone-shaped fired. (For the record, a
        # dash-separated card and a dashed SSN are not domestic phone
        # shapes at all — that grammar wants ten or eleven digits — so
        # the pass order's load-bearing case is the spaced IBAN; see
        # `test_an_iban_is_one_token_not_two_phone_windows`.)
        card = "4111-1111-1111-1111"
        ssn = "123-45-6789"
        text = f"{card} {ssn}"
        expected = f"{_structured_token('cc', card)} {_structured_token('ssn', ssn)}"
        assert scrub_pii(text, PII_RULES_ALL, salt="") == expected
        assert (
            scrub_pii(text, ["contact_phone", "credit_card", "us_ssn"], salt="") == expected
        )
        assert (
            scrub_pii(text, ["us_ssn", "contact_phone", "credit_card"], salt="") == expected
        )
        assert "~" in expected and "phone" not in expected
        # ...and the report names them for what they are: no phone span,
        # no phone count, the structured rules' own types.
        rep = scrub_pii_report(text, PII_RULES_ALL, salt="")
        assert [s["type"] for s in rep["spans"]] == ["credit_card", "us_ssn"]
        assert rep["redacted"] == {"credit_card": 1, "us_ssn": 1}

    def test_an_iban_is_one_token_not_two_phone_windows(self) -> None:
        # The pass order's load-bearing case, in both directions: the
        # phone rule alone splits a spaced IBAN into two domestic tokens
        # (its space-bridged group re-cut), while the full preset takes
        # the whole IBAN first and leaves nothing phone-shaped behind.
        iban = "DE89 3704 0044 0532 0130 00"
        phone_only = scrub_pii(iban, ["contact_phone"], salt="")
        assert phone_only != iban
        assert "DE89" not in phone_only
        assert scrub_pii(iban, PII_RULES_ALL, salt="") == _structured_token("iban", iban)

    def test_api_keys_run_before_the_structured_pass(self) -> None:
        # A key tail that spells a card is one credential: the keys pass
        # eats it whole, so the structured pass never sees it.
        key = "sk-4111-1111-1111-1111-x"
        assert scrub_pii(key, PII_RULES_ALL, salt="") == _key_token("sk-", key)
        # Without the keys rule the card inside is what fires — the order
        # is what makes the credential win.
        card = "4111-1111-1111-1111"
        assert scrub_pii(key, ["credit_card"], salt="") == (
            f"sk-{_structured_token('cc', card)}-x"
        )
        # With an ASCII letter glued directly to the final digit, the card
        # rule declines the candidate on its own.
        glued = "sk-4111-1111-1111-1111x"
        assert scrub_pii(glued, ["credit_card"], salt="") is glued

    def test_all_composes_every_rule_in_one_pass(self) -> None:
        card = "4111-1111-1111-1111"
        ssn = "123-45-6789"
        addr = "192.168.0.1"
        key = "sk-proj-" + _key_tail(48)
        text = f"a@b.co {key} {card} {ssn} {addr} +14155552671"
        assert scrub_pii(text, PII_RULES_ALL, salt="") == (
            f"{_email_token('a@b.co')} {_key_token('sk-proj-', key)} "
            f"{_structured_token('cc', card)} {_structured_token('ssn', ssn)} "
            f"{_structured_token('ipv4', addr)} {_phone_token('+14155552671')}"
        )
        # salt=None salts EVERY enabled rule with the one unified tag —
        # contacts, keys and the structured rules alike.
        unified = "tors/scrub_pii/v1"
        assert scrub_pii(text, PII_RULES_ALL) == (
            f"{_email_token('a@b.co', unified)} "
            f"{_key_token('sk-proj-', key, salt=unified)} "
            f"{_structured_token('cc', card, unified)} "
            f"{_structured_token('ssn', ssn, unified)} "
            f"{_structured_token('ipv4', addr, unified)} "
            f"{_phone_token('+14155552671', unified)}"
        )

    def test_all_is_strictly_idempotent(self) -> None:
        text = (
            "a@b.co 4111-1111-1111-1111 123-45-6789 "
            "DE89 3704 0044 0532 0130 00 192.168.0.1 +14155552671"
        )
        once = scrub_pii(text, PII_RULES_ALL, salt="")
        assert scrub_pii(once, PII_RULES_ALL, salt="") is once

    @given(
        pieces=st.lists(
            st.sampled_from(
                [
                    "a@b.co",
                    "user@192.168.0.1.co",
                    "4111-1111-1111-1111",
                    "123-45-6789",
                    "DE89 3704 0044 0532 0130 00",
                    "192.168.0.1",
                    "+14155552671",
                    "415-555-2671",
                    _OPENAI,
                    "~0123456789ab",
                    " ",
                    ".",
                    "-",
                    "@",
                    "~",
                    "9",
                ]
            ),
            max_size=12,
        )
    )
    @settings(max_examples=300)
    def test_all_outputs_converge_after_two_scrubs(self, pieces: list[str]) -> None:
        # The full pipeline's documented fixed-point bound, attacked at the
        # seams where each pass rewrites material a neighbouring pass scans.
        text = "".join(pieces)
        once = scrub_pii(text, PII_RULES_ALL, salt="")
        twice = scrub_pii(once, PII_RULES_ALL, salt="")
        assert scrub_pii(twice, PII_RULES_ALL, salt="") is twice

    @pytest.mark.parametrize(
        "text",
        [
            "VISA4111111111111111",
            "4111111111111111a",
            "VISA4111 1111 1111 1111",
            "VISA4111-1111-1111-1111",
            "4111 1111 1111 1111x",
            "4111-1111-1111-1111exp",
        ],
    )
    def test_directly_letter_glued_cards_leak_whole_under_all(self, text: str) -> None:
        # The `credit_card` boundary rule declines any directly letter-glued
        # spelling with no cleanly bounded 13-19-digit Luhn-valid window,
        # and no later pass in `PII_RULES_ALL` recovers these ordinary
        # 16-digit forms — the documented whole-leak trade-off.
        assert scrub_pii(text, PII_RULES_ALL, salt="") is text
        rep = scrub_pii_report(text, PII_RULES_ALL, salt="")
        assert rep["text"] == text
        assert rep["spans"] == []
        assert rep["redacted"] == {}

    def test_a_spaced_letter_glued_card_is_partially_recovered_by_the_phone_rule(
        self,
    ) -> None:
        # `credit_card` alone declines this spelling, but under the full
        # preset `contact_phone`'s space-bridged group re-cut redacts the
        # 11-digit window `1111 1111 003`, leaving the glued head and tail
        # verbatim — partial recovery: unredacted digits still leak.
        text = "VISA4111 1111 1111 1111 003a"
        assert scrub_pii(text, ["credit_card"], salt="") is text
        expected = f"VISA4111 1111 {_phone_token('1111 1111 003')}a"
        assert scrub_pii(text, PII_RULES_ALL, salt="") == expected
        rep = scrub_pii_report(text, PII_RULES_ALL, salt="")
        assert rep["text"] == expected
        assert rep["spans"] == [{"type": "contact_phone", "start": 14, "end": 27}]
        assert rep["redacted"] == {"contact_phone": 1}


class TestStructuredReport:
    """The report's accounting for the structured rules: per-rule counts
    under their own names, span `type`s named for the rule, spans in INPUT
    codepoint coordinates (mapped back through the email/keys passes that
    ran before them), and the reconstruction invariant."""

    def test_counts_spans_and_reconstruction(self) -> None:
        card = "4111-1111-1111-1111"
        ssn = "123-45-6789"
        addr = "192.168.0.1"
        iban = "DE89 3704 0044 0532 0130 00"
        text = f"card {card} ssn {ssn} ip {addr} iban {iban}"
        rep = scrub_pii_report(text, PII_RULES_STRUCTURED, salt="")
        assert rep["text"] == scrub_pii(text, PII_RULES_STRUCTURED, salt="")
        assert rep["redacted"] == {
            "credit_card": 1,
            "us_ssn": 1,
            "ipv4": 1,
            "iban": 1,
        }
        assert rep["skipped"] == {}
        assert [s["type"] for s in rep["spans"]] == [
            "credit_card",
            "us_ssn",
            "ipv4",
            "iban",
        ]
        for span in rep["spans"]:
            assert text[span["start"] : span["end"]] == {
                "credit_card": card,
                "us_ssn": ssn,
                "ipv4": addr,
                "iban": iban,
            }[span["type"]]
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_a_span_maps_back_through_the_email_and_keys_passes(self) -> None:
        # The structured pass runs third, so its spans need the two-hop
        # map back through the email pass and then the keys pass; an
        # offset bug shows up as a span that no longer slices the input.
        key = "sk-proj-" + _key_tail(48)
        card = "4111-1111-1111-1111"
        text = f"a@b.co {key} {card}"
        rep = scrub_pii_report(text, PII_RULES_ALL, salt="")
        card_start = text.index(card)
        structured = [s for s in rep["spans"] if s["type"] == "credit_card"]
        assert structured == [
            {"type": "credit_card", "start": card_start, "end": card_start + len(card)}
        ]
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_empty_rules_report_the_structured_shapes_untouched(self) -> None:
        text = "4111-1111-1111-1111"
        assert scrub_pii_report(text, [], salt="") == {
            "text": text,
            "redacted": {},
            "skipped": {},
            "spans": [],
        }

    def test_structured_spans_are_codepoint_indices_after_multibyte_text(self) -> None:
        text = "caf\u00e9 \U0001f600 192.168.0.1"
        rep = scrub_pii_report(text, ["ipv4"], salt="")
        assert rep["spans"] == [
            {
                "type": "ipv4",
                "start": len("caf\u00e9 \U0001f600 "),
                "end": len(text),
            }
        ]
        assert text[rep["spans"][0]["start"] : rep["spans"][0]["end"]] == "192.168.0.1"
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_a_structured_span_nested_in_an_email_domain_maps_to_the_input(self) -> None:
        # Email keeps its domain verbatim, so the later structured pass can
        # redact an address inside it. The report must map that nested span
        # back to the original domain rather than to the staged token.
        text = "user@192.168.0.1.co"
        addr = "192.168.0.1"
        rep = scrub_pii_report(text, PII_RULES_ALL, salt="")
        assert rep["text"] == f"@ipv4~{_hex12(addr)}.co~{_hex12(text)}"
        assert rep["spans"] == [
            {"type": "contact_email", "start": 0, "end": len(text)},
            {
                "type": "ipv4",
                "start": text.index(addr),
                "end": text.index(addr) + len(addr),
            },
        ]
        assert rep["redacted"] == {"contact_email": 1, "ipv4": 1}
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_multiple_structured_spans_share_one_email_mapping(self) -> None:
        # Two addresses in one retained domain reuse the same email edit.
        # The report's stateful cursor must map both, and reconstruction
        # must apply the second replacement after the first changed the
        # staged token's length.
        text = "user@192.168.0.1.a10.0.0.1.co"
        addresses = ("192.168.0.1", "10.0.0.1")
        rep = scrub_pii_report(text, PII_RULES_ALL, salt="")
        assert rep["text"] == (
            f"@ipv4~{_hex12(addresses[0])}.aipv4~{_hex12(addresses[1])}"
            f".co~{_hex12(text)}"
        )
        assert rep["spans"] == [
            {"type": "contact_email", "start": 0, "end": len(text)},
            *[
                {
                    "type": "ipv4",
                    "start": text.index(addr),
                    "end": text.index(addr) + len(addr),
                }
                for addr in addresses
            ],
        ]
        assert rep["redacted"] == {"contact_email": 1, "ipv4": 2}
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_a_nested_structured_span_maps_through_key_and_email_edits(self) -> None:
        # The key-shaped local part makes the email match begin in the key
        # token's digest; the address then nests in that email's domain.
        # This is the full keys -> email -> structured mapping chain.
        text = f"{_OPENAI}@192.168.0.1.co"
        addr = "192.168.0.1"
        key_digest = _hex12(_OPENAI)
        email_match = f"{key_digest}@192.168.0.1.co"
        rep = scrub_pii_report(text, PII_RULES_ALL, salt="")
        assert rep["text"] == (
            f"sk-~@ipv4~{_hex12(addr)}.co~{_hex12(email_match)}"
        )
        assert rep["spans"] == [
            {"type": "api_keys:openai", "start": 0, "end": len(_OPENAI)},
            {"type": "contact_email", "start": len(_OPENAI), "end": len(text)},
            {
                "type": "ipv4",
                "start": text.index(addr),
                "end": text.index(addr) + len(addr),
            },
        ]
        assert rep["redacted"] == {
            "contact_email": 1,
            "api_keys": 1,
            "openai": 1,
            "ipv4": 1,
        }
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_an_iban_span_can_overlap_a_key_head(self) -> None:
        # The keys pass retains AKIA verbatim; the grouped IBAN then eats
        # that head as its final four alphanumerics. Both input spans are
        # real, and reconstruction must leave only the key token's digest
        # remnant after the later IBAN substitution.
        iban = "DE29 00000000000000 AKIA"
        text = iban + "0123456789ABCDEF"
        rep = scrub_pii_report(text, PII_RULES_ALL, salt="")
        assert rep["text"] == (
            f"{_structured_token('iban', iban)}~{_hex12(text[len(iban) - 4 :])}"
        )
        assert rep["spans"] == [
            {"type": "iban", "start": 0, "end": len(iban)},
            {
                "type": "api_keys:aws",
                "start": len(iban) - 4,
                "end": len(text),
            },
        ]
        assert rep["redacted"] == {"api_keys": 1, "aws": 1, "iban": 1}
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    def test_a_phone_span_maps_through_structured_and_email_edits(self) -> None:
        # A phone candidate after an address inside one retained email
        # domain exercises both BackMap hops added for the fourth stage.
        text = "user@192.168.0.1.555.1234567.co"
        addr = "192.168.0.1"
        # The phone grammar includes the leading structural dot in its
        # match, just as it does for a leading dash in ordinary prose.
        phone = ".555.1234567"
        rep = scrub_pii_report(text, PII_RULES_ALL, salt="")
        assert rep["text"] == f"@ipv4~{_hex12(addr)}~{_hex12(phone)}.co~{_hex12(text)}"
        assert rep["spans"] == [
            {"type": "contact_email", "start": 0, "end": len(text)},
            {
                "type": "ipv4",
                "start": text.index(addr),
                "end": text.index(addr) + len(addr),
            },
            {
                "type": "contact_phone",
                "start": text.index(phone),
                "end": text.index(phone) + len(phone),
            },
        ]
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

    @pytest.mark.parametrize(
        "text",
        [
            "41111111-1111-1111-a000-000000000000",
            "run_id=41111111-1111-1111-a000-000000000000",
            "00000000-0000-0000-0000-000000000000",
            "deadbeef-cafe-babe-4111-111111111111",
            "4111-1111-1111 002a0000-0000-0000-0000-000000000000",
        ],
    )
    def test_credit_card_excludes_bounded_canonical_uuids(self, text: str) -> None:
        assert scrub_pii(text, ["credit_card"], salt="") == text
        redactor = CompiledRedactor([Rule.builtin("cc", "pii:credit_card", replace="[REDACTED]")])
        assert redactor.scrub(text) == text

    def test_credit_card_unframed_uuid_trailing_card_still_redacts(self) -> None:
        # Breaking the canonical-UUID framing restores redaction of the
        # trailing 16-digit card (`4111-111111111111`).
        text = "deadbeef0-cafe-babe-4111-111111111111"
        assert scrub_pii(text, ["credit_card"], salt="") == (
            f"deadbeef0-cafe-babe-cc~{_hex12('4111-111111111111')}"
        )

    def test_credit_card_scrubs_real_card_adjacent_to_canonical_uuid(self) -> None:
        card = "4111-1111-1111-1111"
        uuid = "002a0000-0000-0000-0000-000000000000"
        text = f"{card} {uuid}"
        out = scrub_pii(text, ["credit_card"], salt="")
        assert out == f"cc~{_hex12(card)} {uuid}"
        assert scrub_pii(out, ["credit_card"], salt="") == out
        redactor = CompiledRedactor([Rule.builtin("cc", "pii:credit_card", replace="[REDACTED]")])
        assert redactor.scrub(text) == f"[REDACTED] {uuid}"

    def test_iban_and_credit_card_do_not_bridge_into_canonical_uuid(self) -> None:
        text = "DE89 3704 0044 05 32013000-cafe-babe-4111-111111111111"
        assert scrub_pii(text, ["iban", "credit_card"], salt="") == text
        valid_iban = "DE89 3704 0044 0532 0130 00"
        uuid = "32013000-cafe-babe-4111-111111111111"
        out = scrub_pii(f"{valid_iban} {uuid}", ["iban", "credit_card"], salt="")
        assert out == f"iban~{_hex12(valid_iban)} {uuid}"

    @given(
        pieces=st.lists(
            st.sampled_from(
                [
                    "a@b.co",
                    "user@192.168.0.1.co",
                    "user@192.168.0.1.a10.0.0.1.co",
                    _OPENAI,
                    "@192.168.0.1.co",
                    "4111-1111-1111-1111",
                    "123-45-6789",
                    "DE89 3704 0044 0532 0130 00",
                    "DE29 00000000000000 AKIA0123456789ABCDEF",
                    "192.168.0.1",
                    "+14155552671",
                    "415-555-2671",
                    "~0123456789ab",
                    "café",
                    "\U0001f600",
                    " ",
                    ".",
                    "-",
                    "@",
                    "~",
                    "9",
                ]
            ),
            max_size=10,
        )
    )
    @settings(max_examples=300)
    def test_report_spans_reconstruct_across_structured_compositions(
        self, pieces: list[str]
    ) -> None:
        # BackMap assumes every pass emits a monotone span stream and that
        # nested edits compose affinely. Combine those stages rather than
        # trusting one hand-picked layout per corner.
        text = "".join(pieces)
        rep = scrub_pii_report(text, PII_RULES_ALL, salt="")
        assert rep["text"] == scrub_pii(text, PII_RULES_ALL, salt="")
        assert _reconstruct(text, rep["spans"], "") == rep["text"]

"""Contract gate for the secret-token redaction grammars
(``tors.scrub_secrets``/``scrub_secrets_report`` and the
``secret_tokens`` rule of ``tors.scrub_log_text``): the core cited
vendor shapes plus the major-service grammars that share their
canonical spelling with the keys rule, their anchored boundaries, the
rule presets, and the accounting.

What this gate pins:

- per-grammar vectors: every grammar matches its documented shape and
  every vector credential here is SYNTHESIZED or quoted from vendor
  docs' own example spellings (Amazon's `AKIA`+`IOSFODNN7EXAMPLE`) --
  never a real credential. Full-shape literals are assembled at runtime
  so no pushed blob ever carries the contiguous token.
- near-miss boundary sweeps: head-glue attacks per grammar
  (``XAKIA...`` never matches; tail-class extensions are consumed
  maximally; lowercase variants of case-sensitive grammars are
  rejected); the opt-in legacy 40-hex class refuses
  word-glued runs on both sides.
- the preset contract: ``rules=None`` and ``"default"`` both select
the
  high-precision ``SECRET_RULES_DEFAULT`` (no bare 40-hex, no truncated
  PEM); ``"all"`` adds ``github_legacy_token`` and
  ``pem_key_truncated``; ``github_token`` is the prefixed lane only. The
  ``"legacy"`` preset, ``SECRET_RULES_LEGACY`` and the
  ``github_prefixed`` alias are absent from the sub-1.0 surface.
- regex parity: the grammars are pinned differentially against
  their cited Python ``re`` transcriptions (detect-secrets' Slack
  detector verbatim, the AWS/Stripe/GitHub/PEM shapes as the docs spell
  them), over crafted corpora, hypothesis-generated random text, and
  structure-aware per-grammar token strategies. The random lanes SCOPE
  the documented divergences rather than claiming the alphabet avoids
  them: the flat alphabet DOES generate complete escape spellings
  (``%4D``-style, ``\\uXXXX`` -- the alphabet has ``%``, backslash,
  ``u``, ``x`` and hex digits) and glue-prefixed slack heads, and the
  slack
  lane is allowed to diverge in exactly those documented directions
  (the scanner's refusals ARE the contract); see
  ``_slack_divergences``. The token strategies generate complete
  tokens at clean boundaries (head + section skeleton + jitter), where
  parity is exact -- the shape of draw that catches grammar drift (such
  as rejecting digit-led final Slack token sections) immediately.
- Hypothesis properties: scrubbing is idempotent
  (``scrub(scrub(x)) == scrub(x)``, strictly -- tokens are fixed
  points); scrubbing never breaks non-secret text byte-for-byte (the
  identity lane and the span-excluded bytes); report spans re-derive
  from the text by offset round-trip (``text[start:end]`` is the
  matched shape; the token reconstruction equals ``report["text"]``).
- the report shape: all three keys present every time; the stripe rule
  reports live and test separately; the github rules report the prefixed,
  fine-grained and legacy classes separately.
- composition: ``secret_tokens`` composes with the other
  ``scrub_log_text`` rules exactly as ``uri_query_creds`` does (one
  name in the closed set, LAST in the canonical order, on the
  high-precision ``SECRET_RULES_DEFAULT`` set).
"""

from __future__ import annotations

import collections.abc
import hashlib
import random
import re
import string

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

import tors

# --- the cited grammar transcriptions (the regex oracle) -----------------
#
# Each transcription quotes the source its grammar is pinned to; the
# differential lanes race the scanner against ``re`` per rule so a drift
# on either side fails as a mismatch naming the input.

# The prefixed grammars' tail minimums, consumed MAXIMALLY (one long
# key -- the keys rule's own doctrine, and what keeps the pass strictly
# idempotent: the POSTURE CHANGE named at the aws tests below; a
# width-cut residue glued behind the token's own digest composes the
# prefixless legacy class's 40-hex shape). The lookbehind is the
# scanner's shared boundary gate; a SHORTER run is the near-miss
# refusal the {16,}/{36,} minimum spells.
AWS_RE = re.compile(r"(?<![A-Za-z0-9_])(?:AKIA|ASIA)[0-9A-Z]{16,}")
# detect-secrets' SlackDetector denylist[0], verbatim (IGNORECASE).
SLACK_RE = re.compile(r"xox(?:a|b|p|o|s|r)-(?:\d+-)+[a-z0-9]+", re.IGNORECASE)
STRIPE_RE = re.compile(r"(?<![A-Za-z0-9_])(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{24,}")
GITHUB_MODERN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}"
)
# The legacy class: a maximal exactly-40 hex run at a word boundary (the
# extension classes are word chars; the shared glue class's dash/
# underscore refusals are stricter on the head side and the oracle does
# not model the dash refusal -- see the differential corpus note above).
GITHUB_LEGACY_RE = re.compile(r"(?<![A-Za-z0-9_])[0-9a-fA-F]{40}(?![A-Za-z0-9_])")
PEM_RE = re.compile(
    r"-----BEGIN ((?:[A-Za-z0-9]+ )*[A-Za-z0-9]+) PRIVATE KEY-----"
    r"[\s\S]*?-----END \1 PRIVATE KEY-----"
)

# The rule name -> (oracle regex, token head for a match).
_ORACLES: dict[str, tuple[re.Pattern[str], callable]] = {
    "aws_access_key": (AWS_RE, lambda m: m[:4]),
    "slack_token": (SLACK_RE, lambda m: m[:4]),
    "stripe_key": (STRIPE_RE, lambda m: m[:8]),
    "github_token": (GITHUB_MODERN_RE, None),  # split below: two kinds
    "pem_key": (PEM_RE, lambda m: "PEM"),
}


def _digest(salt: str, matched: str) -> str:
    return hashlib.sha256((salt + matched).encode()).hexdigest()[:12]


def _token(rule: str, matched: str, salt: str) -> str:
    head = _ORACLES[rule][1](matched)
    return f"{head}~{_digest(salt, matched)}"


def _github_token_of(matched: str, salt: str) -> str:
    if re.fullmatch(r"[0-9a-fA-F]{40}", matched):
        return f"github~{_digest(salt, matched)}"
    return f"{matched[:4]}~{_digest(salt, matched)}"


# The random alphabet keeps the shapes byte-level interesting: it DOES
# contain %, \, u, x and hex digits, so complete escape spellings
# (%4D-style, \uXXXX) and glue-prefixed slack heads are generatable.
# The parity lanes scope those documented divergences out explicitly
# (_slack_divergences below) -- the alphabet does not exclude them.
_DIFF_ALPHABET = (
    "AKIASXY0123456789" "xoxabprso-1234567890" "skrpk_live_test_"
    "ghpousr_" "abcdefABCDEF" "gGhHjJkK" " \n\t=,;:.!?'\"()[]{}<>"
    "/\\|@#$%^&*+~`" "éあ😀"
)
_DIFF_TEXT = st.text(alphabet=_DIFF_ALPHABET, max_size=220)

_AWS_TAIL = "B2C4E6G8H1J3K5M9"  # exactly 16, [0-9A-Z], synthesized
_GH_BODY36 = "aB3xY9kL2mN5pQ7rS4tU8vW1xY6zA0bC3dEF"
_LEGACY40 = "0123456789abcdef0123456789abcdef01234567"
_STRIPE_TAIL24 = "4eC39HqLyjWDarjtT1zdp7dc"
# The vendors' documented example spellings, assembled at runtime:
# push protection scans the pushed blobs for the contiguous shape, so
# the full token exists only at runtime (the joined value is pinned by
# the vector tests below).
_AMAZON_EXAMPLE = "AKIA" "IOSFODNN7EXAMPLE"
_STRIPE_TEST_TAIL25 = "51AbCdEfGhIjKlMnOpQrStUvw"  # synthesized (test-mode shape)


# --- aws_access_key -----------------------------------------------------


class TestAwsAccessKey:
    def test_documented_and_synthesized_vectors(self) -> None:
        # Amazon's own documented example spelling (IAM, "Manage access
        # keys") plus a synthesized ASIA key.
        for key in [_AMAZON_EXAMPLE, f"ASIA{_AWS_TAIL}"]:
            out = tors.scrub_secrets(key, ["aws_access_key"], salt="")
            assert out == f"{key[:4]}~{_digest('', key)}"

    def test_extension_attacks_never_match(self) -> None:
        # POSTURE CHANGE (the glued-credential fix): a tail extension of
        # the aws class no longer refuses the whole candidate -- the old
        # exact-width refusal LEAKED a real key glued to one more class
        # char. The tail consumes the extension maximally (one long
        # key, the keys rule's own doctrine); the head-glue attacks are
        # the boundary gate's and still refuse outright.
        key = f"AKIA{_AWS_TAIL}"
        for attacked in [f"X{key}", f"x{key}", f"_{key}"]:
            assert tors.scrub_secrets(attacked, ["aws_access_key"]) == attacked, attacked
        for attacked in [f"{key}X", f"{key}9", f"{key}{_AWS_TAIL}"]:
            assert tors.scrub_secrets(attacked, ["aws_access_key"], salt="") == (
                f"AKIA~{_digest('', attacked)}"
            ), attacked

    def test_lowercase_variants_are_rejected(self) -> None:
        text = f"akia{_AWS_TAIL} Akia{_AWS_TAIL} aKIA{_AWS_TAIL}"
        assert tors.scrub_secrets(text, ["aws_access_key"]) == text

    def test_short_tails_are_rejected_long_tails_are_consumed(self) -> None:
        # A 15-char tail is still the near-miss refusal (a shorter run
        # is not the shape); a longer run consumes the whole tail (one
        # long key).
        short = f"AKIA{_AWS_TAIL}"[:-1]
        assert tors.scrub_secrets(short, ["aws_access_key"]) == short
        long_run = f"AKIA{_AWS_TAIL}EXTRA"
        assert tors.scrub_secrets(long_run, ["aws_access_key"], salt="") == (
            f"AKIA~{_digest('', long_run)}"
        )

    def test_clean_boundaries_scrub(self) -> None:
        key = f"AKIA{_AWS_TAIL}"
        assert (
            tors.scrub_secrets(f"key={key}", ["aws_access_key"], salt="")
            == f"key={key[:4]}~{_digest('', key)}"
        )
        out = tors.scrub_secrets(f"{key},", ["aws_access_key"], salt="")
        assert out == f"{key[:4]}~{_digest('', key)},"

    def test_the_url_query_shape_still_anchors(self) -> None:
        key = f"AKIA{_AWS_TAIL}"
        text = f"https://backup?AccessKeyId={key}&X-Amz-Algorithm=AWS4-HMAC-SHA256"
        out = tors.scrub_secrets(text, ["aws_access_key"], salt="")
        expected = (
            f"https://backup?AccessKeyId={key[:4]}~{_digest('', key)}"
            "&X-Amz-Algorithm=AWS4-HMAC-SHA256"
        )
        assert out == expected


# --- slack_token --------------------------------------------------------


class TestSlackToken:
    def test_documented_prefixes_match(self) -> None:
        for token in [
            "xox" "b-123456789012-1234567890123-abcdefghijklmnop",
            # Synthesized.
            "xoxp-111-222-d6bc768406e5c2e6958cfc399b438004",
            "xoxa-1-2-abc123xyz",
            "xoxr-1-2-abc123xyz",
            "xoxs-1-2-abc123xyz",
            "xoxo-1-2-abc123xyz",
        ]:
            out = tors.scrub_secrets(token, ["slack_token"], salt="")
            assert out == f"{token[:4]}~{_digest('', token)}"

    def test_case_insensitive_per_the_cited_grammar(self) -> None:
        token = "XOXB-123-456-ABCDEFABCDEF"
        assert tors.scrub_secrets(token, ["slack_token"], salt="") == f"XOXB~{_digest('', token)}"

    def test_the_cited_ignorecase_head_admits_the_unicode_long_s(self) -> None:
        token = "xox\u017f-1-abcdef"
        assert SLACK_RE.fullmatch(token)
        assert tors.scrub_secrets(token, ["slack_token"], salt="") == (
            f"xox\u017f~{_digest('', token)}"
        )
        assert tors.scrub_log_text(token, ["secret_tokens"]) == "***"
        assert tors.scrub_pii(token, ["api_keys"], salt="") == (
            f"xox\u017f~{_digest('', token)}"
        )
        secret_rep = tors.scrub_secrets_report(token, ["slack_token"], salt="")
        pii_rep = tors.scrub_pii_report(token, ["api_keys"], salt="")
        assert secret_rep["spans"] == [
            {"type": "slack_token", "start": 0, "end": len(token)}
        ]
        assert pii_rep["spans"] == [
            {"type": "api_keys:slack", "start": 0, "end": len(token)}
        ]

    def test_extension_and_shape_attacks(self) -> None:
        token = "xox" "b-123456789012-1234567890123-abcdefghijklmnop"
        assert tors.scrub_secrets(f"X{token}", ["slack_token"]) == f"X{token}"
        # No digit section: not the shape.
        assert tors.scrub_secrets("xoxb-abc", ["slack_token"]) == "xoxb-abc"
        # Trailing dash-run with no final alnum: not the shape.
        assert tors.scrub_secrets("xoxb-1-2-3-", ["slack_token"]) == "xoxb-1-2-3-"
        # xapp- is a different head (Slack's app-level prefix).
        assert tors.scrub_secrets("xapp-1-2-3-abc", ["slack_token"]) == "xapp-1-2-3-abc"

    def test_the_final_alnum_run_is_maximal(self) -> None:
        token = "xoxb-1-2-abcdef0123456789"
        assert tors.scrub_secrets(token, ["slack_token"], salt="") == f"xoxb~{_digest('', token)}"

    def test_final_section_may_start_with_digits_per_the_cited_grammar(self) -> None:
        # The final `[a-z0-9]+` class consumes digits, so a token whose
        # final (secret) section starts with a digit scrubs. The third shape
        # is the modern bot-token layout with a digit-led 32-char secret
        # (~1 in 6 real tokens by uniform first-char odds).
        for token in [
            "xoxb-1-23",
            "xoxb-123-456-789012",
            "xox" "b-123456789012-1234567890123-9f8e7d6c5b4a3211f00d",
        ]:
            assert SLACK_RE.fullmatch(token.lower()), token
            out = tors.scrub_secrets(token, ["slack_token"], salt="")
            assert out != token, token
            assert out == f"{token[:4]}~{_digest('', token)}", token


# --- stripe_key ---------------------------------------------------------


class TestStripeKey:
    def test_all_six_prefixes_match(self) -> None:
        for prefix in ["sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_", "pk_test_"]:
            key = f"{prefix}AbCdEfGhIjKlMnOpQrStUvWx"
            out = tors.scrub_secrets(key, ["stripe_key"], salt="")
            assert out == f"{prefix}~{_digest('', key)}"

    def test_the_report_says_live_or_test(self) -> None:
        live = f"sk_live_{_STRIPE_TAIL24}"
        test = f"sk_test_{_STRIPE_TEST_TAIL25}"
        rep = tors.scrub_secrets_report(f"{live} {test}", ["stripe_key"], salt="")
        assert rep["redacted"] == {"stripe_live": 1, "stripe_test": 1}
        assert [s["type"] for s in rep["spans"]] == ["stripe_live", "stripe_test"]

    def test_extension_attacks_and_short_tails(self) -> None:
        key = f"sk_live_{_STRIPE_TAIL24}"
        assert tors.scrub_secrets(f"x{key}", ["stripe_key"]) == f"x{key}"
        upper = f"SK_LIVE_{_STRIPE_TAIL24}"
        assert tors.scrub_secrets(upper, ["stripe_key"]) == upper
        assert tors.scrub_secrets("sk_live_abc", ["stripe_key"]) == "sk_live_abc"
        # The tail run is maximal: trailing class chars ride along.
        out = tors.scrub_secrets(f"{key}9", ["stripe_key"], salt="")
        assert out == f"sk_live_~{_digest('', key + '9')}"

    def test_sk_org_is_a_documented_exclusion(self) -> None:
        text = "sk_org_AbCdEfGhIjKlMnOpQrStUvWx"
        assert tors.scrub_secrets(text, ["stripe_key"]) == text


# --- github_token -------------------------------------------------------


class TestGithubToken:
    def test_all_five_modern_prefixes_match(self) -> None:
        for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]:
            token = f"{prefix}{_GH_BODY36}"
            out = tors.scrub_secrets(token, ["github_token"], salt="")
            assert out == f"{prefix}~{_digest('', token)}"

    def test_modern_extension_attacks(self) -> None:
        # POSTURE CHANGE (the glued-credential fix), the aws grammar's
        # own: a base62 tail extension no longer refuses the whole
        # candidate -- the old exact-width refusal leaked a real token
        # glued to one more base62 char. The tail consumes the extension
        # maximally (one long key); the `_`-stop case is unchanged (the
        # tail was already exactly 36) and the head-glue/short-tail
        # refusals are the boundary gate's.
        token = f"ghp_{_GH_BODY36}"
        assert tors.scrub_secrets(f"{token}x", ["github_token"], salt="") == (
            f"ghp_~{_digest('', token + 'x')}"
        )
        # `_` is not base62: the token matches, the suffix survives.
        assert (
            tors.scrub_secrets(f"{token}_suffix", ["github_token"], salt="")
            == f"ghp_~{_digest('', token)}_suffix"
        )
        assert tors.scrub_secrets(f"x{token}", ["github_token"]) == f"x{token}"
        short = f"ghp_{_GH_BODY36[:-1]}"
        assert tors.scrub_secrets(short, ["github_token"]) == short

    def test_legacy_hex_class_matches(self) -> None:
        assert (
            tors.scrub_secrets(_LEGACY40, ["github_legacy_token"], salt="")
            == f"github~{_digest('', _LEGACY40)}"
        )
        upper = _LEGACY40.upper()
        assert tors.scrub_secrets(upper, ["github_legacy_token"], salt="") == (
            f"github~{_digest('', upper)}"
        )
        text = f"commit {_LEGACY40} ok"
        assert (
            tors.scrub_secrets(text, ["github_legacy_token"], salt="")
            == f"commit github~{_digest('', _LEGACY40)} ok"
        )

    def test_legacy_boundary_attacks(self) -> None:
        for attacked in [
            f"x{_LEGACY40}", f"{_LEGACY40}x", f"_{_LEGACY40}", f"{_LEGACY40}a", f"-{_LEGACY40}"
        ]:
            assert tors.scrub_secrets(attacked, ["github_token"]) == attacked, attacked
            assert tors.scrub_secrets(attacked, ["github_legacy_token"]) == attacked, attacked
        # 39 and 41 hex chars: not the shape. The prefixless class keeps
        # the exact-width refusal under the glued posture change (no
        # prefix to anchor a width cut on; a 41-hex run is a longer word).
        assert tors.scrub_secrets(_LEGACY40[1:], ["github_legacy_token"]) == _LEGACY40[1:]
        assert tors.scrub_secrets(f"{_LEGACY40}f", ["github_legacy_token"]) == f"{_LEGACY40}f"


# --- the glued-credential posture (the width cut) ------------------------


class TestGluedCredentialPosture:
    """The deliberate posture change: a maximal run matching a prefixed
    grammar's PREFIX structure at more than the pinned width consumes the
    WHOLE run (one long key — the keys rule's own doctrine, the safe
    direction) instead of refusing whole and leaking the credential. One
    agreed outcome on all three surfaces: the credential — and everything
    glued to it — never survives in the clear. The near-miss neighbors
    (a SHORTER run) still refuse."""

    def test_glued_aws_vector_through_all_three_surfaces(self) -> None:
        # Amazon's own documented spelling glued to one more tail char.
        glued = _AMAZON_EXAMPLE + "X"
        credential = _AMAZON_EXAMPLE[4:]  # the 16-char secret tail
        # scrub_secrets: the maximal tail, one span.
        out = tors.scrub_secrets(glued, ["aws_access_key"], salt="")
        assert out == f"AKIA~{_digest('', glued)}"
        assert credential not in out
        # scrub_log_text's secret_tokens rule: the same span, ***-masked.
        assert tors.scrub_log_text(glued, ["secret_tokens"]) == "***"
        # scrub_pii's keys rule: the SAME maximal-tail span (the same
        # doctrine), the digest at the keys rule's own salt — the agreed
        # outcome: no tail in the clear on any surface.
        keys_out = tors.scrub_pii(glued, ["api_keys"], salt="")
        assert credential not in keys_out and keys_out.startswith("AKIA~")

    def test_glued_github_vector_through_all_three_surfaces(self) -> None:
        glued = f"ghp_{_GH_BODY36}x"
        assert tors.scrub_secrets(glued, ["github_token"], salt="") == (
            f"ghp_~{_digest('', glued)}"
        )
        assert _GH_BODY36 not in tors.scrub_secrets(glued, ["github_token"], salt="")
        assert tors.scrub_log_text(glued, ["secret_tokens"]) == "***"
        keys_out = tors.scrub_pii(glued, ["api_keys"], salt="")
        assert _GH_BODY36 not in keys_out
        assert keys_out.startswith("ghp_~")

    def test_near_miss_neighbors_still_refuse(self) -> None:
        # A 15-char run after AKIA and a 35-char token body are shorter
        # than the pinned widths: not the shape, on every surface.
        for text in [f"AKIA{_AWS_TAIL[:-1]}", f"ghp_{_GH_BODY36[:-1]}"]:
            assert tors.scrub_secrets(text, salt="") == text
            assert tors.scrub_log_text(text, ["secret_tokens"]) == text
            assert tors.scrub_pii(text, ["api_keys"], salt="") == text


# --- pem_key ------------------------------------------------------------


class TestPemKey:
    def test_the_whole_block_is_the_span(self) -> None:
        block = (
            "-----BEGIN RSA PRIVATE KEY-----\nMIIB\nxyz\n"
            "-----END RSA PRIVATE KEY-----\n"
        )
        rep = tors.scrub_secrets_report(block, ["pem_key"], salt="")
        assert rep["text"] == f"PEM~{_digest('', block[:-1])}\n"
        assert len(rep["spans"]) == 1
        span = rep["spans"][0]
        assert block[span["start"]:span["end"]].startswith("-----BEGIN RSA PRIVATE KEY-----")
        assert block[span["start"]:span["end"]].endswith("-----END RSA PRIVATE KEY-----")

    def test_unterminated_and_mismatched_are_non_matches(self) -> None:
        open_block = "-----BEGIN RSA PRIVATE KEY-----\nMIIB\nxyz\n"
        assert tors.scrub_secrets(open_block, ["pem_key"]) == open_block
        mismatched = (
            "-----BEGIN RSA PRIVATE KEY-----\naaa\n"
            "-----END EC PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----"
        )
        out = tors.scrub_secrets(mismatched, ["pem_key"], salt="")
        assert out == f"PEM~{_digest('', mismatched)}"

    def test_the_bare_pkcs8_label_scrubs(self) -> None:
        # RFC 7468 section 4 pins the PKCS#8 label as `PRIVATE KEY` with
        # ZERO algorithm words, so the bare block is a private-key block
        # and redacts whole (the old no-words refusal leaked it).
        bare = "-----BEGIN PRIVATE KEY-----\naaa\n-----END PRIVATE KEY-----"
        assert tors.scrub_secrets(bare, ["pem_key"], salt="") == (
            f"PEM~{_digest('', bare)}"
        )
        # A doubled-space label is still not the grammar.
        doubled = "-----BEGIN  PRIVATE KEY-----\naaa\n-----END  PRIVATE KEY-----"
        assert tors.scrub_secrets(doubled, ["pem_key"]) == doubled

    def test_a_zero_word_pgp_shaped_label_is_not_pkcs8(self) -> None:
        # Only `PRIVATE KEY` is RFC 7468's zero-word label. `PRIVATE KEY
        # BLOCK` belongs to `PGP PRIVATE KEY BLOCK`; dropping the PGP word
        # does not create another accepted spelling.
        block = "-----BEGIN PRIVATE KEY BLOCK-----\naaa\n-----END PRIVATE KEY BLOCK-----"
        assert tors.scrub_secrets(block, ["pem_key"]) is block
        assert tors.scrub_pii(block, ["api_keys"]) is block

    def test_adjacent_blocks_each_scrub(self) -> None:
        a = "-----BEGIN RSA PRIVATE KEY-----\naaa\n-----END RSA PRIVATE KEY-----"
        b = "-----BEGIN EC PRIVATE KEY-----\nbbb\n-----END EC PRIVATE KEY-----"
        text = a + b
        rep = tors.scrub_secrets_report(text, ["pem_key"], salt="")
        assert rep["redacted"] == {"pem_private_key": 2}
        assert rep["spans"][0]["end"] <= rep["spans"][1]["start"]


# --- the differential lanes (regex oracle) ------------------------------


@pytest.mark.parametrize(
    ("rule", "oracle"),
    [
        ("aws_access_key", AWS_RE),
        ("slack_token", SLACK_RE),
        ("stripe_key", STRIPE_RE),
        ("pem_key", PEM_RE),
    ],
)
def test_regex_parity_per_grammar(rule: str, oracle: re.Pattern[str]) -> None:
    def sub(match: re.Match[str]) -> str:
        return _token(rule, match.group(0), "")

    corpus = [
        f"key={_LEGACY40}",
        f"AKIA{_AWS_TAIL}AKIA{_AWS_TAIL}",
        "xoxb-1-2-3-4-5-6-7-8-9-0-a",
        f"xoxp-{_STRIPE_TAIL24}-456-abcdefghijklmnop",
        f"sk_live_{_STRIPE_TAIL24}sk_live_{_STRIPE_TAIL24}",
        "-----BEGIN RSA PRIVATE KEY-----\na\n-----END RSA PRIVATE KEY-----",
        "no secrets in this one at all",
    ]
    for text in corpus:
        assert tors.scrub_secrets(text, [rule], salt="") == oracle.sub(sub, text), text


def _slack_divergences(text: str) -> bool:
    """Whether `text` exercises a DOCUMENTED scanner/oracle divergence.

    Three, each pinned crafted-side elsewhere; parity is asserted only
    on draws without one:

    - a backslash or percent anywhere: the alphabet HAS ``%``, ``\\``,
      ``u``, ``x`` and hex digits, so complete escape spellings
      (``%4D``-style, ``\\uXXXX``, an odd-backslash ``\\X``) are
      generatable -- the carve-outs open the shared gate where the
      oracles' plain lookbehinds stay closed (the oracle does not model
      them). Detected conservatively here; the carve-outs themselves
      are pinned by the crafted escape pins.
    - a slack oracle match behind a glue char: the slack oracle spells
      NO lookbehind, the scanner refuses the mid-token head -- the
      refusal IS the documented contract (``TestSecretBoundaryLeakGuards``).
    - a slack oracle match followed by a dash: the greedy regex
      backtracks the trailing dash-run into the final class; the
      scanner's single-pass refusal is the pinned shape
      (``TestSlackToken.test_extension_and_shape_attacks``).
    """
    if "\\" in text or "%" in text:
        return True
    for m in SLACK_RE.finditer(text):
        if m.start():
            prev = text[m.start() - 1]
            if prev.isascii() and (prev.isalnum() or prev == "_"):
                return True
        if m.end() < len(text) and text[m.end()] == "-":
            return True
    return False


@given(_DIFF_TEXT)
@settings(max_examples=300, deadline=None)
def test_aws_and_slack_and_stripe_and_pem_regex_parity_over_random_text(text: str) -> None:
    # Parity is asserted ONLY on draws without a documented divergence
    # (see _slack_divergences: the flat alphabet does generate escape
    # spellings and glue-prefixed slack heads, and the slack lane is
    # allowed to diverge from the oracle in exactly those documented
    # directions -- the scanner's refusals ARE the contract).
    assume(not _slack_divergences(text))
    for rule, oracle in [
        ("aws_access_key", AWS_RE),
        ("slack_token", SLACK_RE),
        ("stripe_key", STRIPE_RE),
        ("pem_key", PEM_RE),
    ]:
        def sub(match: re.Match[str], rule: str = rule) -> str:
            return _token(rule, match.group(0), "")

        assert tors.scrub_secrets(text, [rule], salt="") == oracle.sub(sub, text), (rule, text)


@given(_DIFF_TEXT)
@settings(max_examples=300, deadline=None)
def test_github_regex_parity_over_random_text(text: str) -> None:
    # The modern prefixed lane fires on its prefix; the bare 40-hex
    # class is a separate opt-in rule. Scoped to draws without the
    # documented escape-carve-out divergence, same as the four-grammar
    # lane above.
    assume(not _slack_divergences(text))
    def sub(match: re.Match[str]) -> str:
        return _github_token_of(match.group(0), "")

    parity_text = text
    # The legacy oracle's word-boundary class differs from the shared
    # glue class exactly on dash/underscore-glued heads (documented);
    # exclude those from the random corpus for the legacy lane by
    # comparing the modern oracle and a word-boundary-padded legacy run.
    assert tors.scrub_secrets(parity_text, ["github_token"], salt="") == GITHUB_MODERN_RE.sub(
        sub, parity_text
    )


@given(_DIFF_TEXT)
@settings(max_examples=200, deadline=None)
def test_github_legacy_regex_parity_on_word_boundary_runs(text: str) -> None:
    # The legacy class, alone: feed only shapes whose hex runs are
    # word-bounded on both sides (the oracle's own class), by stripping
    # word chars and dashes/underscores from the corpus.
    cleaned = re.sub(r"[A-Za-z0-9_-]", " ", text)
    def sub(match: re.Match[str]) -> str:
        return f"github~{_digest('', match.group(0))}"

    assert tors.scrub_secrets(cleaned, ["github_legacy_token"], salt="") == (
        GITHUB_LEGACY_RE.sub(sub, cleaned)
    )


# --- the token-grammar strategies (structure-aware generation) -----------
#
# The flat-alphabet lanes above make complete token spellings
# combinatorially rare, so digit-led final sections were rarely generated
# there. These strategies build tokens per grammar instead: a valid head,
# the section skeleton the cited grammar spells, and boundary jitter, so
# complete tokens (digit-led final sections included) occur on nearly every
# draw. The jitter alphabets carry no key-charset chars and no %/\\
# spellings: the generated tokens sit at clean boundaries, where scanner
# and oracle parity is EXACT (the documented divergences -- glue-prefixed
# heads, escape carve-outs, backtracked dash tails -- are scoped out and
# pinned crafted-side, see _slack_divergences).

_DIGITS = "0123456789"
_B62 = string.ascii_letters + _DIGITS
_AWS_TAIL_CHARS = string.ascii_uppercase + _DIGITS
_HEX = "0123456789abcdefABCDEF"
# Boundary jitter: punctuation and CJK only -- nothing in the shared
# glue class, no escape spellings, no dash (a dash after the final run
# would put the draw in the slack lane's documented backtracking cut).
_BOUNDARY_JITTER = " \t=,;:.!?()[]{}\"'`|,éあ😀"

_grammar_jitter = st.text(alphabet=_BOUNDARY_JITTER, max_size=12)

_slack_token_strategy = st.builds(
    lambda pre, head, sections, final, post: (
        f"{pre}{head}-{'-'.join(sections)}-{final}{post}"
    ),
    _grammar_jitter,
    st.sampled_from(
        ["xoxa", "xoxb", "xoxp", "xoxo", "xoxs", "xoxr",
         "XOXA", "XOXB", "XOXP", "XOXO", "XOXS", "XOXR"]
    ),
    # The `(?:\d+-)+` sections: one or more dash-terminated digit runs.
    st.lists(
        st.text(alphabet=_DIGITS, min_size=1, max_size=14),
        min_size=1,
        max_size=4,
    ),
    # The final (secret) run: base62, with a digit-led variant weighted
    # in so digit-led final sections draw at a meaningful rate.
    st.one_of(
        st.text(alphabet=_B62, min_size=1, max_size=40),
        st.builds(
            lambda d, rest: d + rest,
            st.sampled_from(_DIGITS),
            st.text(alphabet=_B62, max_size=39),
        ),
    ),
    _grammar_jitter,
)

_aws_token_strategy = st.builds(
    lambda pre, head, tail, post: f"{pre}{head}{tail}{post}",
    _grammar_jitter,
    st.sampled_from(["AKIA", "ASIA"]),
    st.text(alphabet=_AWS_TAIL_CHARS, min_size=16, max_size=16),
    _grammar_jitter,
)

_stripe_token_strategy = st.builds(
    lambda pre, prefix, tail, post: f"{pre}{prefix}{tail}{post}",
    _grammar_jitter,
    st.sampled_from(
        ["sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_", "pk_test_"]
    ),
    st.text(alphabet=_B62, min_size=24, max_size=48),
    _grammar_jitter,
)

_github_modern_token_strategy = st.builds(
    lambda pre, prefix, body, post: f"{pre}{prefix}{body}{post}",
    _grammar_jitter,
    st.sampled_from(["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]),
    st.text(alphabet=_B62, min_size=36, max_size=36),
    _grammar_jitter,
)

_github_legacy_token_strategy = st.builds(
    lambda pre, body, post: f"{pre}{body}{post}",
    _grammar_jitter,
    st.text(alphabet=_HEX, min_size=40, max_size=40),
    _grammar_jitter,
)

# (rule, oracle lane, generated text): one draw carries a complete
# per-grammar token in boundary-clean jitter. The github rule splits
# into two oracle lanes (modern / legacy), both scrubbed under the one
# rule name.
_GRAMMAR_TOKEN = st.one_of(
    st.tuples(st.just("slack_token"), st.just("slack"), _slack_token_strategy),
    st.tuples(st.just("aws_access_key"), st.just("aws"), _aws_token_strategy),
    st.tuples(st.just("stripe_key"), st.just("stripe"), _stripe_token_strategy),
    st.tuples(
        st.just("github_token"), st.just("github_modern"), _github_modern_token_strategy
    ),
    st.tuples(
        st.just("github_legacy_token"),
        st.just("github_legacy"),
        _github_legacy_token_strategy,
    ),
)

_TOKEN_ORACLES = {
    "slack": (SLACK_RE, lambda m: _token("slack_token", m, "")),
    "aws": (AWS_RE, lambda m: _token("aws_access_key", m, "")),
    "stripe": (STRIPE_RE, lambda m: _token("stripe_key", m, "")),
    "github_modern": (GITHUB_MODERN_RE, lambda m: _github_token_of(m, "")),
    "github_legacy": (GITHUB_LEGACY_RE, lambda m: f"github~{_digest('', m)}"),
}


@given(_GRAMMAR_TOKEN)
@settings(max_examples=250, deadline=None)
def test_grammar_shaped_tokens_stay_in_oracle_parity(
    case: tuple[str, str, str],
) -> None:
    rule, lane, text = case
    oracle, token_of = _TOKEN_ORACLES[lane]

    assert oracle.search(text), f"a complete token must be generated: {text}"
    out = tors.scrub_secrets(text, [rule], salt="")
    # The parity pin: the scanner's span and token equal the cited
    # grammar's over generated complete tokens. A scanner regression
    # that refuses any generated shape (including digit-led final Slack
    # sections) fails both this and the dedicated pin below.
    assert out == oracle.sub(lambda m: token_of(m.group(0)), text), (rule, text)
    assert out != text, f"the generated token must scrub: {text}"


_digit_led_slack_strategy = st.builds(
    lambda pre, head, sections, final, post: (
        f"{pre}{head}-{'-'.join(sections)}-{final}{post}"
    ),
    _grammar_jitter,
    st.sampled_from(["xoxa", "xoxb", "xoxp", "xoxo", "xoxs", "xoxr", "XOXB", "XOXP"]),
    st.lists(
        st.text(alphabet=_DIGITS, min_size=1, max_size=14),
        min_size=1,
        max_size=4,
    ),
    # Every final (secret) section here starts with a digit, generated at
    # strength on every draw.
    st.builds(
        lambda d, rest: d + rest,
        st.sampled_from(_DIGITS),
        st.text(alphabet=_B62, min_size=0, max_size=39),
    ),
    _grammar_jitter,
)


@given(_digit_led_slack_strategy)
@settings(max_examples=200, deadline=None)
def test_generated_digit_led_slack_finals_scrub(token: str) -> None:
    # Digit-led final sections scrub with the head kept, and the scanner's
    # span equals the cited detector's match.
    assert SLACK_RE.search(token), token
    out = tors.scrub_secrets(token, ["slack_token"], salt="")
    assert out == SLACK_RE.sub(
        lambda m: _token("slack_token", m.group(0), ""), token
    ), token
    assert out != token, token


# --- hypothesis properties ----------------------------------------------


@given(_DIFF_TEXT)
@settings(max_examples=300, deadline=None)
def test_scrubbing_is_idempotent(text: str) -> None:
    once = tors.scrub_secrets(text)
    twice = tors.scrub_secrets(once)
    assert twice == once


@given(_DIFF_TEXT)
@settings(max_examples=300, deadline=None)
def test_the_second_scrub_is_the_identity_object(text: str) -> None:
    once = tors.scrub_secrets(text)
    assert tors.scrub_secrets(once) is once


@given(_DIFF_TEXT)
@settings(max_examples=200, deadline=None)
def test_report_matches_scrub_and_spans_round_trip(text: str) -> None:
    rep = tors.scrub_secrets_report(text)
    assert rep["text"] == tors.scrub_secrets(text)
    assert set(rep) == {"text", "redacted", "spans"}
    rebuilt = []
    cursor = 0
    for span in rep["spans"]:
        assert span["type"].count("_") >= 1
        matched = text[span["start"]:span["end"]]
        assert matched, "a span must re-derive from the input text"
        if matched[:4].lower() == "xoxb" or re.fullmatch(
            r"(?:AKIA|ASIA)[0-9A-Z]{16,}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}", matched
        ):
            rebuilt.append(text[cursor:span["start"]])
            head = matched[: 8 if matched[2:3] == "_" and matched[:2] in ("sk", "rk", "pk") else 4]
            rebuilt.append(f"{head}~{_digest('', matched)}")
            cursor = span["end"]
        else:
            rebuilt.append(text[cursor:span["start"]])
            if re.fullmatch(r"[0-9a-fA-F]{40}", matched):
                rebuilt.append(f"github~{_digest('', matched)}")
            else:
                rebuilt.append(f"PEM~{_digest('', matched)}")
            cursor = span["end"]
    rebuilt.append(text[cursor:])
    assert "".join(rebuilt) == rep["text"]


# --- the report shape ---------------------------------------------------


def test_the_report_has_all_keys_on_empty_input() -> None:
    assert tors.scrub_secrets_report("") == {"text": "", "redacted": {}, "spans": []}


def test_redacted_omits_absent_kinds() -> None:
    rep = tors.scrub_secrets_report("nothing to see")
    assert rep == {"text": "nothing to see", "redacted": {}, "spans": []}


def test_selection_restricts_the_grammars() -> None:
    text = f"AKIA{_AWS_TAIL} xoxb-1-2-abcdefabcdef"
    assert (
        tors.scrub_secrets(text, ["slack_token"], salt="")
        == f"AKIA{_AWS_TAIL} xoxb~{_digest('', 'xoxb-1-2-abcdefabcdef')}"
    )
    assert tors.scrub_secrets(text, []) == text


def test_unknown_rule_is_a_value_error() -> None:
    with pytest.raises(ValueError, match="aws_access_key"):
        tors.scrub_secrets("x", ["not_a_rule"])


def test_identity_return_contract() -> None:
    text = "plain log line, nothing secret"
    assert tors.scrub_secrets(text) is text
    fired = tors.scrub_secrets(f"key AKIA{_AWS_TAIL} here")
    assert tors.scrub_secrets(fired) is fired


# --- the scrub_log_text composition ------------------------------------


#: Credentials covering every vendor family whose head `scrub_secrets` emits,
#: so the composition lane exercises a representative of the whole token
#: surface. The head set itself is pinned exhaustively against the grammar
#: table in `src/secret_impl.rs`'s unit tests; here the point is the two
#: public calls composing end to end.
_CORRELATION_TOKEN_CREDENTIALS: tuple[str, ...] = (
    _AMAZON_EXAMPLE,
    "ASIA" + _AWS_TAIL,
    "xox" "b-123456789012-1234567890123-abcdefghijklmnop",
    "xox" "\u017f-1-abcdef",
    "sk_live_" + _STRIPE_TAIL24,
    "sk_test_" + _STRIPE_TEST_TAIL25,
    "ghp_" + _GH_BODY36,
    "github_pat_" + "aB3xY9kL2mN5pQ7rS4tU8v",
    _LEGACY40,
    "pat" + "aB3xY9kL2mN5pQ" + "." + "0123456789abcdef" * 4,
    "SG." + "aB3xY9kL2mN5pQ7rS4tU8v" + "." + "aB3xY9kL2mN5pQ7rS4tU8vW1xY6zA0bC3dEFaB3xY9kL2mN5p",
    "whsec_" + "aB3xY9kL2mN5pQ7rS4tU8vW1",
    "hf_" + "aB3xY9kL2mN5pQ7rS4tU",
    "gsk_" + "aB3xY9kL2mN5pQ7rS4tU",
    "npm_" + "aB3xY9kL2mN5pQ7rS4tU8vW1xY6zA0bC3dEF",
    "pypi-AgE" + "a" * 50,
    "sk-proj-" + "a" * 40,
    "sk-ant-" + "a" * 40,
    "AIza" + "a" * 40,
    "xai-" + "a" * 40,
    "ya29." + "a" * 40,
    "AccountKey=" + "a" * 40,
    "glpat-" + "a" * 40,
    "azxdev_" + "a" * 40,
    "fw_" + "a" * 40,
    "_gitlab_session=" + "a" * 40,
    "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghij",
    "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
)


class TestScrubLogTextComposition:
    def test_secret_tokens_is_one_name_in_the_closed_set(self) -> None:
        token = "xox" "b-123456789012-1234567890123-abcdefghijklmnop"
        text = f"auth {token} ok"
        assert tors.scrub_log_text(text, ["secret_tokens"]) == "auth *** ok"
        assert tors.scrub_log_text(text) == "auth *** ok"
        # Selection works like any other rule name.
        assert tors.scrub_log_text(text, ["pg_detail_lines"]) == text

    def test_it_composes_with_the_credential_rules(self) -> None:
        text = f"pg://u:p@h?password=secret token={_AMAZON_EXAMPLE}"
        out = tors.scrub_log_text(text)
        assert "password=***" in out
        assert "AKIA" not in out
        assert "p@" not in out

    def test_unknown_name_still_names_the_full_set(self) -> None:
        with pytest.raises(ValueError, match="secret_tokens"):
            tors.scrub_log_text("x", ["nope"])

    def test_pem_blocks_mask_in_log_text(self) -> None:
        block = "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"
        assert tors.scrub_log_text(f"loaded {block}", ["secret_tokens"]) == "loaded ***"

    def test_legacy_hex_stays_out_of_log_text(self) -> None:
        # The log chain's `secret_tokens` rule is the high-precision set:
        # a bare 40-hex run (indistinguishable from a git SHA) survives
        # it, and a prefixed token masks.
        sha = f"token {_LEGACY40} end"
        assert tors.scrub_log_text(sha, ["secret_tokens"]) == sha
        token = f"token ghp_{_GH_BODY36} end"
        assert tors.scrub_log_text(token, ["secret_tokens"]) == "token *** end"

    def test_a_scrubbed_token_survives_every_log_rule(self) -> None:
        # Composition: a correlation token is already the redacted form, so
        # `scrub_log_text` leaves it verbatim instead of masking it again.
        # Every rule is checked alone so the failure names the lane that
        # claims the token.
        for credential in _CORRELATION_TOKEN_CREDENTIALS:
            token = tors.scrub_secrets(credential, "all", salt="")
            assert "~" in token and token != credential, credential
            text = f"creds {token} end"
            for rule in tors.LOG_RULES_ALL:
                assert tors.scrub_log_text(text, [rule]) == text, (credential, rule)
            assert tors.scrub_log_text(text, tors.LOG_RULES_ALL) == text, credential

    def test_a_scrubbed_jwt_correlation_token_survives_http_status_diagnostics(
        self,
    ) -> None:
        jwt = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghij"
        assert tors.scrub_secrets(jwt, "all") == "Bearer~2cfeea2142b1"
        line = f"Authorization: {jwt} :: 401"
        scrubbed = tors.scrub_secrets(line, "all")

        assert scrubbed == "Authorization: Bearer~2cfeea2142b1 :: 401"
        for rules in (["auth_headers_strict"], tors.LOG_RULES_ALL):
            out = tors.scrub_log_text(scrubbed, rules)
            assert out == scrubbed, rules
            assert out is scrubbed, rules
        literal = "Authorization: Bearer super_secret_token_987654321 :: 401"
        assert tors.scrub_secrets(literal, "all") == literal
        assert (
            tors.scrub_log_text(literal, "all")
            == "Authorization: Bearer *** :: 401"
        )

    def test_a_pii_only_token_is_not_a_secret_correlation_token(self) -> None:
        # The seven AWS resource-ID heads belong to the keys rule, never to
        # the secret surface, so a token for them is not preserved: the log
        # chain still masks the value it sits in.
        for head in ("AGPA", "AIDA", "AIPA", "ANPA", "ANVA", "AROA", "A3T"):
            # `A3T` is the one resource-ID row on the 17-char tail that keeps
            # every AWS row's total width 20.
            tail = _AWS_TAIL + ("X" if head == "A3T" else "")
            resource_id = head + tail
            pii_token = tors.scrub_pii(resource_id, ["api_keys"], salt="")
            assert pii_token.startswith(head + "~"), resource_id
            assert (
                tors.scrub_log_text(
                    f"access_token={pii_token}", ["uri_query_creds_bare"]
                )
                == "access_token=***"
            ), head

    def test_a_wrong_digest_or_glued_suffix_is_not_preserved(self) -> None:
        # The token grammar is exact: uppercase hex, the wrong digest width,
        # and a glued suffix all fail closed and are masked as ordinary text.
        for value in (
            "AKIA~0123456789AB",
            "AKIA~0123456789a",
            "AKIA~0123456789abc",
            "AKIAx~0123456789ab",
        ):
            assert (
                tors.scrub_log_text(f"access_token={value}", ["uri_query_creds_bare"])
                == "access_token=***"
            ), value
        assert (
            tors.scrub_log_text(
                "access_token=AKIA~0123456789absecret", ["uri_query_creds_bare"]
            )
            == "access_token=***"
        )


# --- grammar-edge boundary pins ------------------------------------------
#
# Leak hunts at the grammar edges: position 0 / end, punctuation and CJK
# adjacency, JSON/URL/markdown/quoted-log-field contexts, consecutive
# tokens, exact-width runs inside longer runs (both directions), PEM
# armor spellings. The PEM contract is position-free: any clean boundary
# anchors (indentation included) -- the docs pin no column-0 requirement,
# and these pins hold that open.


@pytest.mark.parametrize(
    ("rule", "token"),
    [
        ("aws_access_key", f"AKIA{_AWS_TAIL}"),
        ("slack_token", "xoxb-1-2-abcdefabcdef"),
        ("stripe_key", f"sk_live_{_STRIPE_TAIL24}"),
        ("github_token", f"ghp_{_GH_BODY36}"),
        ("github_legacy_token", _LEGACY40),
    ],
)
class TestSecretBoundaryLeakGuards:
    # The head the token keeps verbatim (`AKIA`, `sk_live_`, ...); the
    # SECRET half is what must never survive a scrub.
    @staticmethod
    def _secret(rule: str, token: str) -> str:
        return token[8:] if rule == "stripe_key" else token[4:]

    def test_token_at_position_zero_and_at_the_end(self, rule: str, token: str) -> None:
        for text in [token, token + " tail", "tail " + token]:
            rep = tors.scrub_secrets_report(text, [rule], salt="")
            assert sum(rep["redacted"].values()) == 1, (rule, text)
            out = tors.scrub_secrets(text, [rule], salt="")
            assert self._secret(rule, token) not in out, (rule, text)

    def test_head_suffix_of_a_longer_word_never_fires(self, rule: str, token: str) -> None:
        # The head glued to a preceding word char (`[A-Za-z0-9_]`) is
        # mid-token: `MYAKIA...` (AKIA as the suffix of a longer word),
        # `xxoxb-...`.
        for glued in ["M" + token, "x" + token, "_" + token]:
            assert tors.scrub_secrets(glued, [rule]) == glued, glued

    def test_punctuation_and_cjk_bracket_adjacency(self, rule: str, token: str) -> None:
        for sep in [",", ")", "]", "\u3001", "\uff09", "\u300c", " ", "\t"]:
            text = f"a{sep}{token}{sep}b"
            out = tors.scrub_secrets(text, [rule], salt="")
            assert self._secret(rule, token) not in out, (rule, text)
            # CJK/emoji adjacency must not EXTEND the match either: the
            # span re-derives to exactly the token, never wider.
            wide = f"\u30ed{token}\U0001f600"
            rep = tors.scrub_secrets_report(wide, [rule], salt="")
            span = rep["spans"][0]
            assert wide[span["start"] : span["end"]] == token, (rule, wide)

    def test_inside_json_url_markdown_and_quoted_log_fields(
        self, rule: str, token: str
    ) -> None:
        for text in [
            f'{{"key": "{token}"}}',
            f"https://svc/x?token={token}&next=1",
            f"`{token}`",
            f"[see `{token}`](https://x)",
            f'req_id="a1" key={token} status=200',
        ]:
            out = tors.scrub_secrets(text, [rule], salt="")
            assert self._secret(rule, token) not in out, (rule, text)

    def test_consecutive_tokens_with_a_separator_both_fire(
        self, rule: str, token: str
    ) -> None:
        for sep in [" ", ",", "\u3001"]:
            text = token + sep + token
            rep = tors.scrub_secrets_report(text, [rule], salt="")
            assert sum(rep["redacted"].values()) == 2, (rule, text)

    def test_consecutive_tokens_without_a_separator(
        self, rule: str, token: str
    ) -> None:
        # Back-to-back with no separator: the second head is glued to
        # the first token's tail, and the joined run re-reads per
        # grammar. POSTURE CHANGE (the glued-credential fix): the
        # prefixed width-minimum grammars no longer near-miss to ZERO --
        # the old exact-width refusal leaked the whole joined run. The
        # maximal tail consumes the join ONCE (one long key: aws's tail
        # class runs straight through the second `AKIA` head, github's
        # base62 through the second `ghp`); the prefixless legacy class
        # keeps the exact-40 refusal (no prefix to anchor a minimum on):
        # zero. The 24+ stripe tail matches once (its `_`-stop keeps the
        # second head glue-refused); the slack final alnum run rides
        # into the second token's `xoxb` head and matches once. Pinned
        # as the runs actually read.
        run = token + token
        rep = tors.scrub_secrets_report(run, [rule], salt="")
        expected = {
            "aws_access_key": 1,
            "slack_token": 1,
            "stripe_key": 1,
            # Two parametrized github rows: the prefixed class consumes
            # the join once; the prefixless legacy class refuses.
            "github_token": 1,
            "github_legacy_token": 0,
        }[rule]
        assert sum(rep["redacted"].values()) == expected, (rule, run)


class TestPemArmorEdgeCases:
    def test_crlf_armor_lines(self) -> None:
        block = (
            "-----BEGIN RSA PRIVATE KEY-----\r\nabc\r\n"
            "-----END RSA PRIVATE KEY-----\r\n"
        )
        rep = tors.scrub_secrets_report(block, ["pem_key"], salt="")
        assert rep["redacted"] == {"pem_private_key": 1}
        assert rep["text"].startswith("PEM~")
        assert rep["text"].endswith("\r\n")

    def test_indentation_and_leading_blank_lines_still_fire(self) -> None:
        # The pinned contract is position-free (a clean boundary anchors):
        # the docs claim no column-0 requirement and none is enforced.
        block = (
            "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"
        )
        for text in ["  " + block, "\n\n" + block, "loaded " + block + " ok"]:
            rep = tors.scrub_secrets_report(text, ["pem_key"], salt="")
            assert rep["redacted"] == {"pem_private_key": 1}, text
        # Trailing whitespace on the BEGIN line: the body is any bytes.
        padded = block.replace("-----\nabc", "-----  \nabc", 1)
        assert tors.scrub_secrets_report(padded, ["pem_key"])["redacted"] == {
            "pem_private_key": 1
        }

    def test_legacy_hex_after_a_json_escape_stays_glued(self) -> None:
        # The escape carve-outs open the shared gate, but the legacy
        # class's own word-glue rule dominates on the head side (the
        # escape tail `y` is a word char) -- the regex oracle's
        # lookbehind agrees; pinned so the asymmetry with the prefix
        # grammars (which DO fire after the same escape) is deliberate.
        text = '{"m": "x\\ny' + _LEGACY40 + '"}'
        assert tors.scrub_secrets(text, ["github_legacy_token"]) == text


class TestReplacementIdempotence:
    def test_no_replacement_token_is_itself_token_shaped(self) -> None:
        # Hostile salts cannot spell a head (K, _ and ~ are outside the
        # hex digest alphabet) and the 12-hex digest is too short for
        # the exact-width classes: every output must survive a rescan
        # for the same and for ALL rules, whatever the salt.
        tokens = [
            f"AKIA{_AWS_TAIL}",
            "xoxb-1-2-abcdefabcdef",
            f"sk_live_{_STRIPE_TAIL24}",
            f"ghp_{_GH_BODY36}",
            _LEGACY40,
            "-----BEGIN RSA PRIVATE KEY-----\naaa\n-----END RSA PRIVATE KEY-----",
            # The new lanes: hostile salts must not spell a head here
            # either, and every digest half stays inert.
            "github_pat_" + _alnum(22),
            "pat" + _alnum(14) + "." + ("0123456789abcdef" * 4),
            "SG." + _alnum(22) + "." + _alnum(43),
            "whsec_" + _alnum(24),
            "whsk_" + _alnum(24),
            "hf_" + _alnum(20),
            "gsk_" + _alnum(20),
            "npm_" + _alnum(36),
            "pypi-AgE" + _alnum(50),
        ]
        for salt in ["", "a", "tors/scrub_secrets/v1", "\u30ed\u30b0\U0001f600", "~"]:
            for token in tokens:
                out = tors.scrub_secrets(token, salt=salt)
                # The rescan (same salt AND all rules) is the identity.
                assert tors.scrub_secrets(out, salt=salt) is out, (salt, token)


class TestSecretApiValidation:
    def test_wrong_types_are_rejected(self) -> None:
        with pytest.raises(TypeError):
            tors.scrub_secrets(b"x")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            tors.scrub_secrets("x", 42)  # type: ignore[arg-type]
        # A bare string is a PRESET name, so a rule name spelled bare is
        # not a rule selection: the ValueError names the presets.
        with pytest.raises(ValueError, match="'default', 'all'"):
            tors.scrub_secrets("x", "aws_access_key")
        with pytest.raises(TypeError):
            tors.scrub_secrets("x", (r for r in ["aws_access_key"]))  # type: ignore[arg-type]

    def test_tuples_and_duplicate_names_are_accepted(self) -> None:
        key = f"AKIA{_AWS_TAIL}"
        assert tors.scrub_secrets(key, ("aws_access_key",), salt="") == (
            f"AKIA~{_digest('', key)}"
        )
        assert tors.scrub_secrets(key, ["aws_access_key", "aws_access_key"], salt="") == (
            f"AKIA~{_digest('', key)}"
        )

    def test_salt_none_is_the_default_salt(self) -> None:
        key = f"AKIA{_AWS_TAIL}"
        assert tors.scrub_secrets(key) == tors.scrub_secrets(
            key, salt="tors/scrub_secrets/v1"
        )
        assert tors.scrub_secrets(key, salt="\u30ed\u30b0") != tors.scrub_secrets(key)


# --- hypothesis: hostile-alphabet properties -----------------------------


_HOSTILE_ALPHABET = (
    "AKIA" "ASIA" "xoxb" "XOXB" "sk_live_" "ghp_" "github" "PEM"
    "0123456789abcdefABCDEF" "-_~" "%\\uUxX" "\x1b" " \n\r\t"
    ",;:.()[]{}\"'`\u3001\uff09\u300c" "\u30ed\u30b0\U0001f600"
)
_HOSTILE_TEXT = st.text(alphabet=_HOSTILE_ALPHABET, max_size=300)


_with_salt = st.tuples(_HOSTILE_TEXT, st.text(max_size=8))


@given(_with_salt)
@settings(max_examples=250, deadline=None)
def test_hostile_alphabet_idempotence_and_identity_object(case: tuple[str, str]) -> None:
    text, salt = case
    once = tors.scrub_secrets(text, salt=salt)
    twice = tors.scrub_secrets(once, salt=salt)
    assert twice == once
    assert tors.scrub_secrets(once, salt=salt) is once


@given(_HOSTILE_TEXT)
@settings(max_examples=250, deadline=None)
def test_hostile_alphabet_report_spans_tile_input(text: str) -> None:
    rep = tors.scrub_secrets_report(text, salt="")
    assert rep["text"] == tors.scrub_secrets(text, salt="")
    assert set(rep) == {"text", "redacted", "spans"}
    rebuilt = []
    cursor = 0
    for span in rep["spans"]:
        assert span["type"] in {
            "aws_access_key",
            "slack_token",
            "stripe_live",
            "stripe_test",
            "github_token",
            "github_legacy_token",
            "pem_private_key",
            "github_pat",
            "airtable_token",
            "sendgrid_key",
            "webhook_secret",
            "huggingface_token",
            "groq_key",
            "npm_token",
            "pypi_token",
        }
        assert span["start"] >= cursor
        # Codepoint indices into the INPUT re-derive the matched shape.
        assert text[span["start"]:span["end"]]
        rebuilt.append(text[cursor:span["start"]])
        cursor = span["end"]
    rebuilt.append(text[cursor:])
    assert "".join(rebuilt) == text, "the spans do not tile the input"


def test_report_spans_round_trip_on_cjk_adjacency() -> None:
    key = f"AKIA{_AWS_TAIL}"
    text = f"\u30ed\u30b0 key={key} \u7d42\u308f\u308a"
    rep = tors.scrub_secrets_report(text, salt="")
    assert [s["type"] for s in rep["spans"]] == ["aws_access_key"]
    span = rep["spans"][0]
    assert text[span["start"]:span["end"]] == key
    assert rep["text"] == f"\u30ed\u30b0 key=AKIA~{_digest('', key)} \u7d42\u308f\u308a"


def test_100kb_token_dense_smoke() -> None:
    unit = f"key=AKIA{_AWS_TAIL} sha1={_LEGACY40} ok\n"
    text = unit * (100_000 // len(unit) + 1)
    out = tors.scrub_secrets(text, "all")
    assert tors.scrub_secrets(out, "all") is out
    assert f"AKIA{_AWS_TAIL}" not in out
    assert _LEGACY40 not in out


# --- The major-service vendor grammars and the presets -------------------
#
# One vector per new grammar, every credential SYNTHESIZED (the shapes are
# assembled at runtime from cyclic alphabets, never a real token). The
# canonical spellings are `pii_impl::KeyGrammar`'s rows; `scrub_pii`
# carries the same shapes as key families, so the cross-surface pins below
# keep the two scanners on one grammar.

_ALNUM = string.ascii_letters + _DIGITS
_HEX_CHARS = "abcdef"


def _alnum(n: int) -> str:
    return "".join(_ALNUM[i % len(_ALNUM)] for i in range(n))


def _hex_tail(n: int) -> str:
    return "".join(_HEX_CHARS[i % len(_HEX_CHARS)] for i in range(n))


# (rule, token, token head): one synthesized vector per new grammar.
_VENDOR_VECTORS: tuple[tuple[str, str, str], ...] = (
    ("github_pat", "github_pat_" + _alnum(22), "github_pat_"),
    ("airtable_token", "pat" + _alnum(14) + "." + ("0123456789abcdef" * 4), "pat"),
    ("sendgrid_key", "SG." + _alnum(22) + "." + _alnum(43), "SG."),
    ("webhook_secret", "whsec_" + _alnum(24), "whsec_"),
    ("webhook_secret", "whsk_" + _alnum(24), "whsk_"),
    ("huggingface_token", "hf_" + _alnum(20), "hf_"),
    ("groq_key", "gsk_" + _alnum(20), "gsk_"),
    ("npm_token", "npm_" + _alnum(36), "npm_"),
    ("pypi_token", "pypi-AgE" + _alnum(50), "pypi-AgE"),
)


class TestMajorServiceGrammars:
    @pytest.mark.parametrize(
        ("rule", "token", "head"), _VENDOR_VECTORS, ids=[v[0] + "-" + v[2] for v in _VENDOR_VECTORS]
    )
    def test_the_grammar_scrubs_with_its_verbatim_head(
        self, rule: str, token: str, head: str
    ) -> None:
        rep = tors.scrub_secrets_report(token, [rule], salt="")
        assert rep["text"] == f"{head}~{_digest('', token)}"
        assert len(rep["spans"]) == 1
        span = rep["spans"][0]
        assert (span["start"], span["end"]) == (0, len(token))
        assert token[span["start"] : span["end"]] == token
        # Strictly idempotent under the same and the all-rules lane.
        once = tors.scrub_secrets(token, [rule], salt="")
        assert tors.scrub_secrets(once, [rule], salt="") is once
        assert tors.scrub_secrets(once, salt="") is once

    @pytest.mark.parametrize(
        ("rule", "text"),
        [
            ("github_pat", "github_pat_" + _alnum(21)),
            ("airtable_token", "pat" + _alnum(13) + "." + _hex_tail(64)),
            ("airtable_token", "pat" + _alnum(14) + "." + _hex_tail(63)),
            ("sendgrid_key", "SG." + _alnum(21) + "." + _alnum(43)),
            ("sendgrid_key", "SG." + _alnum(22) + "." + _alnum(42)),
            ("webhook_secret", "whsec_" + _alnum(23)),
            ("webhook_secret", "whsk_" + _alnum(23)),
            ("huggingface_token", "hf_" + _alnum(19)),
            ("groq_key", "gsk_" + _alnum(19)),
            ("npm_token", "npm_" + _alnum(35)),
            ("pypi_token", "pypi-AgE" + _alnum(49)),
            # Benign prose the recall-broadened floors must not eat.
            ("huggingface_token", "hf_model_checkpoint_dir"),
            ("groq_key", "gsk_config_var"),
            ("airtable_token", "pat" + _alnum(14) + ".not-a-hex-secret-" + _alnum(40)),
            ("github_pat", "xgithub_pat_" + _alnum(22)),
        ],
    )
    def test_near_misses_and_benign_prose_stay_identity(self, rule: str, text: str) -> None:
        assert tors.scrub_secrets(text, [rule]) == text
        assert tors.scrub_secrets(text, "all") == text

    def test_the_cennan_segmented_pat_scrubs_beside_the_legacy_run(self) -> None:
        # The Cennan grammar pair: 12 chars, `.`, 43+ chars, and the
        # legacy 20+ run — both under the one `minted` key family.
        segmented = "cn-" + _alnum(12) + "." + _alnum(43)
        legacy = "cn-" + _alnum(20)
        for token in (segmented, legacy):
            rep = tors.scrub_pii_report(segmented if token is segmented else legacy)
            # The report carries the rule total and the per-family count.
            assert rep["redacted"] == {"api_keys": 1, "minted": 1}, token
            assert tors.scrub_pii(token, salt="").startswith("cn-~")

    def test_the_secret_and_keys_scanners_share_one_grammar(self) -> None:
        # Single source of truth: each vendor vector is one span in
        # `scrub_pii` too, at exactly the same coordinates.
        family = {
            "github_pat": "github",
            "airtable_token": "airtable",
            "sendgrid_key": "sendgrid",
            "webhook_secret": "webhook_secret",
            "huggingface_token": "huggingface",
            "groq_key": "groq",
            "npm_token": "npm",
            "pypi_token": "pypi",
        }
        for rule, token, _head in _VENDOR_VECTORS:
            secret = tors.scrub_secrets_report(token, [rule], salt="")["spans"]
            pii = tors.scrub_pii_report(token, families=[family[rule]], salt="")["spans"]
            assert len(secret) == len(pii) == 1, token
            assert (secret[0]["start"], secret[0]["end"]) == (
                pii[0]["start"],
                pii[0]["end"],
            ), token

    def test_vendor_specific_tail_alphabets_reach_both_scanners(self) -> None:
        cases = [
            ("github_pat", "github", "github_pat_" + "-" * 22, "github_pat_"),
            (
                "airtable_token",
                "airtable",
                "pat" + _alnum(14) + "." + "0123456789ABCDEF" * 4,
                "pat",
            ),
            (
                "sendgrid_key",
                "sendgrid",
                "SG." + "_-" * 11 + "." + "-_" * 21 + "_",
                "SG.",
            ),
            ("webhook_secret", "webhook_secret", "whsec_" + "+/=_-" * 5, "whsec_"),
            ("webhook_secret", "webhook_secret", "whsk_" + "+/=" * 8, "whsk_"),
            ("pypi_token", "pypi", "pypi-AgE" + "_-" * 25, "pypi-AgE"),
            (
                # The shared Cennan charset is part of both frozen shapes.
                "minted",
                "minted",
                "cn-" + "_-" * 6 + "." + "-_" * 21 + "_",
                "cn-",
            ),
        ]
        for rule, family, token, head in cases:
            expected = f"{head}~{_digest('', token)}"
            secret_rules = [] if rule == "minted" else [rule]
            assert tors.scrub_secrets(token, secret_rules, salt="") == (
                token if rule == "minted" else expected
            )
            assert tors.scrub_pii(token, ["api_keys"], families=[family], salt="") == expected

    def test_case_insensitive_slack_grammar_reaches_both_scanners(self) -> None:
        token = "XOXB-123-456-ABCDEFABCDEF"
        expected = f"XOXB~{_digest('', token)}"

        assert tors.scrub_secrets(token, ["slack_token"], salt="") == expected
        assert tors.scrub_pii(token, ["api_keys"], families=["slack"], salt="") == expected

    def test_the_pkcs8_bare_label_scrubs_in_both_scanners(self) -> None:
        bare = "-----BEGIN PRIVATE KEY-----\naaa\n-----END PRIVATE KEY-----"
        assert tors.scrub_secrets(bare, ["pem_key"], salt="") == f"PEM~{_digest('', bare)}"
        assert tors.scrub_pii(bare, ["api_keys"], salt="").startswith("PEM~")

    def test_pem_key_truncated_redacts_through_eof(self) -> None:
        open_block = "key=-----BEGIN RSA PRIVATE KEY-----\nMIIB\nxyz"
        # `pem_key` refuses; the truncated lane redacts to EOF.
        assert tors.scrub_secrets(open_block, ["pem_key"]) == open_block
        out = tors.scrub_secrets(open_block, ["pem_key_truncated"], salt="")
        assert out == f"key=PEM~{_digest('', open_block[len('key='):])}"
        # A complete block keeps its normal span in the same lane.
        complete = "-----BEGIN RSA PRIVATE KEY-----\naaa\n-----END RSA PRIVATE KEY----- tail"
        out = tors.scrub_secrets(complete, ["pem_key_truncated"], salt="")
        assert out.endswith(" tail")
        # Selecting both is one fused scan with the same output.
        both = ["pem_key", "pem_key_truncated"]
        for text in (open_block, complete):
            assert tors.scrub_secrets(text, both, salt="") == tors.scrub_secrets(
                text, ["pem_key_truncated"], salt=""
            )
        # An unterminated block followed by a complete block never leaves
        # raw key bytes behind.
        dense = open_block + "\n" + complete
        dense_out = tors.scrub_secrets(dense, both, salt="")
        assert "MIIB" not in dense_out
        assert "BEGIN RSA" not in dense_out
        # The zero-word PKCS#8 header uses the same fail-closed lane.
        open_bare = "-----BEGIN PRIVATE KEY-----\nMIIB\nxyz"
        assert tors.scrub_secrets(open_bare, ["pem_key"]) == open_bare
        assert tors.scrub_secrets(open_bare, ["pem_key_truncated"], salt="") == (
            f"PEM~{_digest('', open_bare)}"
        )
        # The report names the same kind for both lanes.
        rep = tors.scrub_secrets_report(open_block, ["pem_key_truncated"], salt="")
        assert rep["redacted"] == {"pem_private_key": 1}

    @pytest.mark.parametrize("terminated", [True, False], ids=["complete", "truncated"])
    def test_a_vendor_tail_cannot_hide_an_adjacent_pem_body(self, terminated: bool) -> None:
        # A shared-charset tail must not consume just the BEGIN half of an
        # adjacent block: doing so hides the header from the PEM lane while
        # leaving the secret body verbatim.
        body = "RAWKEYBODY"
        end = "\n-----END RSA PRIVATE KEY-----" if terminated else ""
        token = "github_pat_" + _alnum(22)
        armor = "-----BEGIN RSA PRIVATE KEY-----\n"
        text = token + armor + body + end
        pem_rule = "pem_key" if terminated else "pem_key_truncated"

        out = tors.scrub_secrets(text, ["github_pat", pem_rule], salt="")
        assert body not in out

        # The report shape this fix defines: TWO adjacent spans — the
        # vendor token clamped before the armor, then the block — each
        # kind counted once, never one span swallowing the other.
        rep = tors.scrub_secrets_report(text, ["github_pat", pem_rule], salt="")
        assert rep["text"] == out
        assert rep["redacted"] == {"github_pat": 1, "pem_private_key": 1}
        assert [(s["type"], s["start"], s["end"]) for s in rep["spans"]] == [
            ("github_pat", 0, len(token)),
            ("pem_private_key", len(token), len(text)),
        ]

        if terminated:
            pii_out = tors.scrub_pii(text, ["api_keys"], salt="")
            assert body not in pii_out


    @pytest.mark.parametrize("terminated", [True, False], ids=["complete", "truncated"])
    @pytest.mark.parametrize(
        ("rule", "token"),
        [
            *((rule, token) for rule, token, _head in _VENDOR_VECTORS),
            ("aws_access_key", f"AKIA{_AWS_TAIL}"),
            ("github_token", f"ghp_{_GH_BODY36}"),
            ("slack_token", "xoxb-1-2-abcdefabcdef"),
        ],
        ids=[f"{rule}-{head}" for rule, _token, head in _VENDOR_VECTORS]
        + ["aws", "github-modern", "slack"],
    )
    def test_every_secret_tail_class_preserves_pem_adjacency(
        self, terminated: bool, rule: str, token: str
    ) -> None:
        """The PEM-head boundary cut must hold for every secret tail class.

        Shared, base64, split, and custom-match tails all meet the same
        armor boundary; a complete block and the fail-closed lane must each
        produce two adjacent spans without exposing the key body.
        """
        body = "RAWKEYBODY"
        end = "\n-----END RSA PRIVATE KEY-----" if terminated else ""
        armor = "-----BEGIN RSA PRIVATE KEY-----\n"
        text = token + armor + body + end
        pem_rule = "pem_key" if terminated else "pem_key_truncated"

        rep = tors.scrub_secrets_report(text, [rule, pem_rule], salt="")

        assert body not in rep["text"]
        assert rep["redacted"] == {rule: 1, "pem_private_key": 1}
        assert [(s["type"], s["start"], s["end"]) for s in rep["spans"]] == [
            (rule, 0, len(token)),
            ("pem_private_key", len(token), len(text)),
        ]


class TestSecretRulePresets:
    def test_the_exported_presets_are_the_pinned_name_tuples(self) -> None:
        assert tors.SECRET_RULES_DEFAULT == (
            "aws_access_key",
            "slack_token",
            "stripe_key",
            "github_token",
            "pem_key",
            "github_pat",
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
        )
        assert tors.SECRET_RULES_ALL == (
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
        )
        for preset in (tors.SECRET_RULES_DEFAULT, tors.SECRET_RULES_ALL):
            assert isinstance(preset, tuple)
        # The `"legacy"` preset and its exported tuple are gone from the
        # sub-1.0 surface.
        assert not hasattr(tors, "SECRET_RULES_LEGACY")

    def test_none_is_the_default_preset_byte_for_byte(self) -> None:
        text = (
            f"AKIA{_AWS_TAIL} xoxb-1-2-abcdefabcdef sk_live_{_STRIPE_TAIL24} "
            f"ghp_{_GH_BODY36} {_LEGACY40} "
            "-----BEGIN RSA PRIVATE KEY-----\naaa\n-----END RSA PRIVATE KEY----- "
            "pat" + _alnum(14) + "." + ("0123456789abcdef" * 4)
        )
        for preset in (
            None,
            "default",
            list(tors.SECRET_RULES_DEFAULT),
            tors.SECRET_RULES_DEFAULT,
        ):
            assert tors.scrub_secrets(text, preset) == tors.scrub_secrets(text)
        # The bare SHA is the one shape the default set deliberately
        # leaves alone.
        assert _LEGACY40 in tors.scrub_secrets(text)

    def test_default_excludes_the_recall_biased_lanes(self) -> None:
        sha = f"commit {_LEGACY40}"
        assert tors.scrub_secrets(sha, "default") == sha
        assert tors.scrub_secrets(sha, "all") != sha
        # An unterminated PEM block is the truncated lane's business.
        open_block = "-----BEGIN RSA PRIVATE KEY-----\nMIIB\nxyz"
        assert tors.scrub_secrets(open_block, "default") == open_block
        assert tors.scrub_secrets(open_block, "all") != open_block

    def test_empty_sequence_is_the_identity(self) -> None:
        text = f"AKIA{_AWS_TAIL}"
        out = tors.scrub_secrets(text, [])
        assert out is text

    def test_malformed_names_are_value_errors(self) -> None:
        with pytest.raises(ValueError, match="pypi_token"):
            tors.scrub_secrets("x", ["nope"])
        with pytest.raises(ValueError, match="'default', 'all'"):
            tors.scrub_secrets("x", "nope")
        # The removed 0.19-adjacent aliases are not accepted names.
        for gone in ("legacy", "github_prefixed"):
            with pytest.raises(ValueError):
                tors.scrub_secrets("x", [gone])
            with pytest.raises(ValueError):
                tors.scrub_secrets("x", gone)
        with pytest.raises(TypeError):
            tors.scrub_secrets("x", tuple(range(3)))  # type: ignore[arg-type]

    def test_a_surrogate_in_a_string_preset_is_refused_as_config(self) -> None:
        for function in (tors.scrub_secrets, tors.scrub_secrets_report):
            with pytest.raises(UnicodeEncodeError):
                function("x", "\ud800")

    def test_a_lying_len_sequence_is_walked_not_reserved(self) -> None:
        # Bounded sequence extraction: pyo3's `Option<Vec<String>>` sized
        # the Vec from `__len__` (2**62) and panicked with capacity overflow.
        # The bounded walk never reads `__len__`, so the two real items are
        # taken and the selection folds normally.
        class Liar(collections.abc.Sequence):
            def __len__(self) -> int:
                return 2**62

            def __getitem__(self, i: int) -> str:
                if i >= 2:
                    raise IndexError
                return ("aws_access_key", "pypi_token")[i]

        key = f"AKIA{_AWS_TAIL}"
        token = "pypi-AgE" + _alnum(50)
        assert tors.scrub_secrets(f"{key} {token}", Liar(), salt="") == (
            f"AKIA~{_digest('', key)} pypi-AgE~{_digest('', token)}"
        )

        # A sequence that never runs out aborts at the walk's cap with a
        # catchable ValueError, never an unbounded walk or a panic.
        class Endless(collections.abc.Sequence):
            def __len__(self) -> int:
                return 2**62

            def __getitem__(self, i: int) -> str:
                return "aws_access_key"

        with pytest.raises(ValueError, match="too many items"):
            tors.scrub_secrets("x", Endless())

    def test_the_github_lanes_select_their_own_rules(self) -> None:
        pat = "github_pat_" + _alnum(22)
        ghp = "ghp_" + _GH_BODY36
        # `github_token` is the PREFIXED lane: the five heads, never the
        # fine-grained head and never the bare hex run.
        assert tors.scrub_secrets(pat, ["github_token"]) == pat
        assert tors.scrub_secrets(ghp, ["github_token"]) != ghp
        assert tors.scrub_secrets(_LEGACY40, ["github_token"]) == _LEGACY40
        # `github_pat` alone: the fine-grained head only.
        assert tors.scrub_secrets(pat, ["github_pat"]) != pat
        assert tors.scrub_secrets(ghp, ["github_pat"]) == ghp
        # `github_legacy_token` alone: the bare hex class only.
        assert tors.scrub_secrets(_LEGACY40, ["github_legacy_token"]) != _LEGACY40
        assert tors.scrub_secrets(ghp, ["github_legacy_token"]) == ghp
        # The report labels each lane's kind.
        for rules, text, kind in [
            (["github_pat"], pat, "github_pat"),
            (["github_token"], ghp, "github_token"),
            (["github_legacy_token"], _LEGACY40, "github_legacy_token"),
        ]:
            rep = tors.scrub_secrets_report(text, rules, salt="")
            assert [s["type"] for s in rep["spans"]] == [kind], (rules, text)


class TestMultiRuleComposition:
    """The golden composition lane: overlapping selectors fold into one
    left-to-right scan, deterministic output/counts/spans regardless of
    the caller's order or duplication."""

    _PAT = "github_pat_" + "aB3xY9kL2mN5pQ7rS4tU8vW"
    _GHP = "ghp_" + _GH_BODY36
    _LEGACY = _LEGACY40

    def test_overlapping_github_selectors_fold_into_one_scan(self) -> None:
        text = f"{self._PAT} {self._GHP} {self._LEGACY}"
        rules = ["github_pat", "github_token", "github_legacy_token"]
        rep = tors.scrub_secrets_report(text, rules, salt="")
        assert [s["type"] for s in rep["spans"]] == [
            "github_pat",
            "github_token",
            "github_legacy_token",
        ]
        assert rep["redacted"] == {
            "github_pat": 1,
            "github_token": 1,
            "github_legacy_token": 1,
        }
        # Caller order and duplicates are irrelevant; the same input set
        # folds to the same bits.
        for permutation in (
            list(reversed(rules)),
            rules + rules,
            ["github_token", "github_legacy_token", "github_pat"],
        ):
            assert tors.scrub_secrets_report(text, permutation, salt="") == rep

    def test_the_pem_lanes_fuse_into_one_scan(self) -> None:
        open_block = "-----BEGIN RSA PRIVATE KEY-----\nMIIB\nxyz"
        complete = "-----BEGIN EC PRIVATE KEY-----\naaa\n-----END EC PRIVATE KEY-----"
        text = f"{complete}\n{open_block}"
        for rules in (
            ["pem_key", "pem_key_truncated"],
            ["pem_key_truncated", "pem_key"],
            ["pem_key_truncated"],
        ):
            rep = tors.scrub_secrets_report(text, rules, salt="")
            # The complete block keeps its span; the unterminated head
            # redacts the rest: two exact spans and one digest per block.
            assert rep["text"] == (
                f"PEM~{_digest('', complete)}\nPEM~{_digest('', open_block)}"
            )
            assert rep["redacted"] == {"pem_private_key": 2}
            assert rep["spans"] == [
                {"type": "pem_private_key", "start": 0, "end": len(complete)},
                {
                    "type": "pem_private_key",
                    "start": len(complete) + 1,
                    "end": len(text),
                },
            ], rules

    def test_an_explicit_sequence_equals_its_preset(self) -> None:
        for preset in ("default", "all"):
            airtable = "pat" + _alnum(14) + "." + ("0123456789abcdef" * 4)
            text = f"AKIA{_AWS_TAIL} {_LEGACY40} {airtable}"
            names = getattr(tors, f"SECRET_RULES_{preset.upper()}")
            assert tors.scrub_secrets(text, list(names)) == tors.scrub_secrets(text, preset)

    @pytest.mark.parametrize(
        ("rule", "token", "expected_head"),
        [
            ("openai_key", "sk-" + _alnum(40), "sk-"),
            ("openai_key", "sk-proj-" + _alnum(40), "sk-proj-"),
            ("openai_key", "sk-svcacct-" + _alnum(40), "sk-svcacct-"),
            ("anthropic_key", "sk-ant-" + _alnum(40), "sk-ant-"),
            ("google_api_key", "AIza" + _alnum(35), "AIza"),
            ("xai_key", "xai-" + _alnum(40), "xai-"),
            ("gcp_oauth_token", "ya29." + _alnum(40), "ya29."),
            ("azure_account_key", "AccountKey=" + _alnum(40), "AccountKey="),
            ("gitlab_token", "glpat-" + _alnum(40), "glpat-"),
            ("gitlab_token", "_gitlab_session=" + _alnum(40), "_gitlab_session="),
            ("modal_token", "ak-" + _alnum(40), "ak-"),
            ("fireworks_key", "fw-" + _alnum(40), "fw-"),
            ("minted_token", "w-" + _alnum(43), "w-"),
            ("minted_token", "w-" + _alnum(32), "w-"),
            ("minted_token", "wa-" + _alnum(32), "wa-"),
            ("minted_token", "wa-" + _alnum(43), "wa-"),
            ("jwt_token", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc", "Bearer"),
            ("jwt_token", "bearer\teyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc", "bearer"),
        ],
    )
    def test_shared_key_families_match_scrub_pii_under_default_and_all(
        self, rule: str, token: str, expected_head: str
    ) -> None:
        expected = f"{expected_head}~{_digest('', token)}"
        for rules in (None, "default", "all", [rule]):
            out = tors.scrub_secrets(token, rules, salt="")
            assert out == expected, (rule, rules, out)
            assert tors.scrub_secrets(out, rules, salt="") is out
        sec_rep = tors.scrub_secrets_report(token, "all", salt="")
        pii_rep = tors.scrub_pii_report(token, ["api_keys"], salt="")
        assert sec_rep["redacted"] == {rule: 1}
        assert [(s["start"], s["end"]) for s in sec_rep["spans"]] == [
            (s["start"], s["end"]) for s in pii_rep["spans"]
        ]


# --- the new grammars' differential lane ---------------------------------
#
# Each row is an INDEPENDENT `re` transcription of the vendor shape the
# scanner pins (the same posture as the 0.18 grammars' `_ORACLES` lane):
# the scanner's span set must equal the regex's over a corpus of
# positives, near-misses and benign prose, so a drift on either side
# fails as a mismatch naming the input. The lookbehind is the shared
# boundary gate as the prefix grammars spell it; the samples stay clear
# of the escape/CSI/PEM carve-outs, where the scanner deliberately
# fires and a bare lookbehind would not. Each entry carries an
# independent `re` transcription, the corpus, and the token head's width
# (`0` for the multi-head rows, whose head is read off the match).
_VENDOR_DIFFERENTIAL: dict[str, tuple[re.Pattern[str], tuple[str, ...], int]] = {
    "github_pat": (
        re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_-]{22,}"),
        (
            "github_pat_" + _alnum(22),
            "-github_pat_" + _alnum(22),
            "github_pat_" + _alnum(21),
            "xgithub_pat_" + _alnum(22),
            "_github_pat_" + _alnum(22),
            "pat " + _alnum(30) + " github_pat_" + _alnum(40) + " tail",
        ),
        11,
    ),
    "airtable_token": (
        re.compile(r"(?<![A-Za-z0-9_])pat[A-Za-z0-9]{14}\.[0-9a-fA-F]{64,}"),
        (
            "pat" + _alnum(14) + "." + ("0123456789abcdef" * 4),
            "-pat" + _alnum(14) + "." + ("0123456789abcdef" * 4),
            "_pat" + _alnum(14) + "." + ("0123456789abcdef" * 4),
            "pat" + _alnum(13) + "." + ("abcdef" * 11),
            "pat" + _alnum(14) + "." + ("abcdef" * 8),
            "id pat" + _alnum(14) + "." + ("0123456789abcdef" * 5) + " end",
        ),
        3,
    ),
    "sendgrid_key": (
        re.compile(r"(?<![A-Za-z0-9_])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43,}"),
        (
            "SG." + _alnum(22) + "." + _alnum(43),
            "-SG." + _alnum(22) + "." + _alnum(43),
            "_SG." + _alnum(22) + "." + _alnum(43),
            "SG." + _alnum(21) + "." + _alnum(43),
            "SG." + _alnum(22) + "." + _alnum(42),
            "key SG." + _alnum(22) + "." + _alnum(60) + " ok",
        ),
        3,
    ),
    "webhook_secret": (
        re.compile(
            r"(?<![A-Za-z0-9_])(?:whsec_[A-Za-z0-9+/=_-]{24,}|whsk_[A-Za-z0-9+/=]{24,})"
        ),
        (
            "whsec_" + _alnum(24),
            "-whsec_" + _alnum(24),
            "whsk_" + _alnum(24),
            "-whsk_" + _alnum(24),
            "_whsec_" + _alnum(24),
            "whsec_" + _alnum(23),
            "whsk_" + _alnum(23),
            "a whsec_" + _alnum(24) + " b whsk_" + _alnum(30) + " c",
        ),
        0,
    ),
    "huggingface_token": (
        re.compile(r"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{20,}"),
        (
            "hf_" + _alnum(20),
            "build-hf_" + _alnum(20),
            "env_hf_" + _alnum(20),
            "hf_" + _alnum(19),
            "hf_model_checkpoint_dir",
            "tok hf_" + _alnum(34) + " end",
        ),
        3,
    ),
    "groq_key": (
        re.compile(r"(?<![A-Za-z0-9_])gsk_[A-Za-z0-9]{20,}"),
        (
            "gsk_" + _alnum(20),
            "build-gsk_" + _alnum(20),
            "env_gsk_" + _alnum(20),
            "gsk_" + _alnum(19),
            "gsk_config_var",
            "key gsk_" + _alnum(52) + " ok",
        ),
        4,
    ),
    "npm_token": (
        re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36,}"),
        (
            "npm_" + _alnum(36),
            "ci-npm_" + _alnum(36),
            "ci_npm_" + _alnum(36),
            "npm_" + _alnum(35),
            "key npm_" + _alnum(36) + " more",
        ),
        4,
    ),
    "pypi_token": (
        re.compile(r"(?<![A-Za-z0-9_])pypi-AgE[A-Za-z0-9_-]{50,}"),
        (
            "pypi-AgE" + _alnum(50),
            "-pypi-AgE" + _alnum(50),
            "_pypi-AgE" + _alnum(50),
            "pypi-AgE" + _alnum(49),
            "pypi-AgE" + _alnum(50) + "." + _alnum(20),
        ),
        8,
    ),
}


@pytest.mark.parametrize(
    ("rule", "cases", "head_len"),
    [(rule, spec[1], spec[2]) for rule, spec in _VENDOR_DIFFERENTIAL.items()],
    ids=list(_VENDOR_DIFFERENTIAL),
)
def test_the_new_grammars_match_their_regex_transcription(
    rule: str, cases: tuple[str, ...], head_len: int
) -> None:
    pattern = _VENDOR_DIFFERENTIAL[rule][0]
    for text in cases:
        expected = [m.group(0) for m in pattern.finditer(text)]
        rep = tors.scrub_secrets_report(text, [rule], salt="")
        actual = [text[s["start"] : s["end"]] for s in rep["spans"]]
        assert actual == expected, (rule, text)
        # And the reported text is exactly the span splice.
        assert rep["text"] == pattern.sub(
            lambda m: f"{m.group(0)[: _token_head_len(head_len, m.group(0))]}~"
            f"{_digest('', m.group(0))}",
            text,
        ), (rule, text)


def _token_head_len(head_len: int, matched: str) -> int:
    """The token head's width for one oracle match: the row's literal
    head, or — for the multi-head rows — the prefix the match spells."""
    if head_len:
        return head_len
    for head in ("github_pat_", "whsec_", "whsk_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"):
        if matched.startswith(head):
            return len(head)
    raise AssertionError(f"no head in {matched!r}")


class TestMintedGatewayBands:
    """The `w-`/`wa-` urlsafe bands on the shared table: the guard admits
    random-shaped gateway tokens at the guarded widths and leaves slug-shaped
    identifiers, hex digests, UUIDs, and shorter tails alone in both scanners."""

    @pytest.mark.parametrize(
        ("token", "head"),
        [
            ("w-" + _alnum(32), "w-"),
            ("w-" + _alnum(42), "w-"),
            ("w-AbCdEf0123456789_GhIjKlMnOpQrStUv", "w-"),
            ("w-Xq7rT2pL9vB4nM8kZ1sD6fG3hJ5cW0aE", "w-"),
            # All lowercase and all hex at exactly 43: this would fail the
            # guard, so it pins the legacy unconditional floor exactly.
            ("w-" + "a" * 43, "w-"),
            ("w-north-west-energy-rfp-2026-annual-report-final", "w-"),
            ("wa-" + _alnum(32), "wa-"),
            ("wa-" + _alnum(43), "wa-"),
            ("wa-AbCdEf0123456789_GhIjKlMnOpQrStUv", "wa-"),
        ],
    )
    def test_gateway_tokens_fire_in_both_scanners(self, token: str, head: str) -> None:
        expected = f"{head}~{_digest('', token)}"
        assert tors.scrub_secrets(token, "all", salt="") == expected
        assert tors.scrub_pii(token, ["api_keys"], families=["minted"], salt="") == expected
        secret_rep = tors.scrub_secrets_report(token, "all", salt="")
        pii_rep = tors.scrub_pii_report(token, ["api_keys"], salt="")
        assert secret_rep["text"] == expected
        assert [(s["start"], s["end"]) for s in secret_rep["spans"]] == [
            (s["start"], s["end"]) for s in pii_rep["spans"]
        ]
        assert tors.scrub_secrets(expected, "all", salt="") is expected

    @pytest.mark.parametrize(
        "text",
        [
            "wa-north-west-energy-rfp-2026-annual",
            "w-2026-annual-report",
            "wa-state-department-of-ecology-2026",
            "wa-State-Department-Of-Ecology-2026",
            "w-Project-Alpha-Deployment-Cfg-001",
            "wa-WashingtonStateDeptOfEcologyWaAb",
            "wa-north-west-energy-rfp-2026-annual-report-final",
            "w-2026-12-13T10-20-30Z-utc-stamp-1",
            "wa-550E8400-e29B-41D4-A716-446655440000",
            "w-0123456789abcdef0123456789abcdef",
            "w-" + _alnum(31),
            "wa-" + _alnum(31),
            "foo-wa-AbCdEf0123456789_GhIjKlMnOpQrStUv",
        ],
    )
    def test_slugs_digests_uuids_and_shorter_tails_stay_identical(
        self, text: str
    ) -> None:
        assert tors.scrub_secrets(text, "all", salt="") is text
        assert tors.scrub_pii(text, ["api_keys"], families=["minted"], salt="") == text

    def test_a_seeded_corpus_of_token_urlsafe_shaped_tails_fires(self) -> None:
        # A deterministic sample of 32-char base64url tails. The `aB1` opening
        # guarantees the case mix and digit a real `secrets.token_urlsafe(24)`
        # almost always has, so the corpus does not depend on the guard's
        # documented ~1e-5 miss on a uniform draw; the 29 random chars keep the
        # breadth, and the fixed seed makes a recall regression a red case.
        rng = random.Random(2026_0501)
        alphabet = string.ascii_letters + string.digits + "-_"
        tails = [
            "aB1" + "".join(rng.choice(alphabet) for _ in range(29))
            for _ in range(500)
        ]
        for head in ("w-", "wa-"):
            for tail in tails:
                token = head + tail
                assert (
                    tors.scrub_secrets(token, "all", salt="")
                    == f"{head}~{_digest('', token)}"
                ), token

    def test_a_seeded_kebab_slug_corpus_stays_identical(self) -> None:
        # Lowercase and Title-Case kebab identifiers at the guarded widths.
        rng = random.Random(2026_0502)
        words = ["north", "west", "energy", "report", "annual", "deployment", "ecology"]
        slugs: list[str] = []
        for _ in range(300):
            picked: list[str] = []
            width = 0
            while width < 32:
                word = rng.choice(words)
                width += len(word) + (1 if picked else 0)
                picked.append(word)
            lower = "-".join(picked)
            assert 32 <= len(lower) <= 42, lower
            slugs.append(lower)
            slugs.append("-".join(w[0].upper() + w[1:] for w in picked))
        for slug in slugs:
            for head in ("w-", "wa-"):
                text = head + slug
                assert tors.scrub_secrets(text, "all", salt="") is text, text


class TestHyphenLeftBoundary:
    """Unambiguous vendor prefixes and Slack accept a literal ASCII hyphen on
    the left while short lowercase hyphenated heads, Bearer JWTs, bare 40-hex
    tokens, and word/underscore-glued heads remain anchored."""

    @pytest.mark.parametrize(
        ("lead", "token", "head"),
        [
            ("-", f"AKIA{_AWS_TAIL}", "AKIA"),
            ("build-", "hf_" + _alnum(20), "hf_"),
            ("build-", "gsk_" + _alnum(20), "gsk_"),
            ("-", f"ghp_{_GH_BODY36}", "ghp_"),
            ("-", "sk-proj-" + _alnum(20), "sk-proj-"),
            ("-", "sk-ant-" + _alnum(20), "sk-ant-"),
            ("my-app-", f"sk_live_{_STRIPE_TAIL24}", "sk_live_"),
            ("prefix-", "xoxb-1-2-abcdefabcdef", "xoxb"),
        ],
    )
    def test_unambiguous_prefixes_scrub_after_hyphen_and_converge_in_one_round(
        self, lead: str, token: str, head: str
    ) -> None:
        text = f"{lead}{token}"
        rep = tors.scrub_secrets_report(text, "all", salt="")
        assert rep["text"] == f"{lead}{head}~{_digest('', token)}"
        assert len(rep["spans"]) == 1
        assert (rep["spans"][0]["start"], rep["spans"][0]["end"]) == (len(lead), len(text))
        assert tors.scrub_secrets(rep["text"], "all", salt="") is rep["text"]

    @pytest.mark.parametrize(
        "text",
        [
            f"my_AKIA{_AWS_TAIL}",
            "env_hf_" + _alnum(20),
            "deploy-cn-north-1-production-service-v2",
            "project-xai-explainability-pipeline",
            "region-ak-anchorage-production-cluster",
            "report-wk-2026-12-weekly-summary-final",
            "edge-fw-production-ingress-policy-v3",
            "locale-sk-slovakia-translations-bundle",
            "prefix-wd-" + _alnum(43),
            "prefix-w-" + _alnum(43),
            "prefix-cn-" + _alnum(12) + "." + _alnum(43),
            "-Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc",
            f"-{_LEGACY40}",
            f"sha1-{_LEGACY40}",
        ],
    )
    def test_underscore_kebab_jwt_and_legacy_hex_stay_identity(self, text: str) -> None:
        assert tors.scrub_secrets(text, "all", salt="") is text

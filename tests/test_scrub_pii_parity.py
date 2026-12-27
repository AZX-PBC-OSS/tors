"""Differential parity for the tors scrub_pii port: tors against the
quoted-pin oracle transcribed into ``tests/reference.py`` as
``reference_scrub_pii`` — its two pattern shapes and both token fields
quoted as literals, with the digest salt parameterized (``salt=""`` is
the minimal byte-exact token spelling). The pin is the grammar's
definition: a change to either side is a deliberate grammar change,
landed here and in ``tests/reference.py`` together. Mapping:
``tors.scrub_pii(text, rules, salt=salt) ==
reference_scrub_pii(text, rules, salt=salt)`` for every ``rules``/``salt``
lane below.

tors's phone rule carries one deliberate extension past the quoted
grammar: the domestic NANP matcher (un-plussed shapes the quoted grammar
leaves untouched), and the api_keys rule carries a second (the
credential families). The lanes are split accordingly: every
QUOTED-PIN lane below routes on the domestic guard — the input guard
for single-rule lanes, the email-pass-output guard for BOTH-rules lanes
(the matcher runs on the email pass's result, and the email local
removal can trim a too-long digit run into a phone shape) — and on the
keys guard for every lane where api_keys is active (the keys pass runs
BEFORE the email pass, so a key-free input leaves it the identity and
the email-pass output the domestic guard needs is the same both engines
produce) — parity is asserted exactly where the quoted grammar's own
semantics apply — and ``TestDomesticExtension`` / ``TestApiKeyExtension``
pin the other side in both directions (the reference must leave the
shape, tors must scrub exactly the span), so a regression on either
side of an extension fails loudly instead of surfacing as a parity
mystery. tors's argument-boundary contract for a str holding lone
surrogates (neutralized 1:1 to ``U+FFFD``, so the scrub is total) is
pinned in ``tests/test_surrogate_totality.py`` and ``tests/test_scrub_pii.py``;
the quoted grammar has no surrogate class, so the reference leaves such
text untouched and the lanes below never feed it one.
"""

from __future__ import annotations

import hashlib
import unicodedata
from functools import cache

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

import tors
from reference import (
    SCRUB_PII_EMAILS,
    SCRUB_PII_PHONES,
    SCRUB_PII_SEPARATORS,
    reference_scrub_pii,
)

# The grammar-edge fragments the corpus composes with the zoo pieces: the
# backtracking corners (a domain split that leaves a trailing digit, the
# one-letter-TLD non-match, the adjacent-match re-fire pair), the phone
# anchoring edges, and a Unicode-digit spelling (codepoint-built, the
# reference.py pure-ASCII-source idiom).
_ARABIC_TWELVE = "+" + "".join(chr(0x0660 + i % 10) for i in range(12))
_EDGE_FRAGMENTS = [
    "a@b.co9",
    "a@b.co.",
    "a@b.c.d",
    "a@b.co9@x.yz",
    "a@b@c.co",
    "a!b@x.co",
    "https://user@x.io/path",
    "+1234567",
    "+12345678",
    "+1+4155552671",
    "+ (415) 555-2671",
    "+4712345678 1234567890",
    _ARABIC_TWELVE,
    "read 4096 bytes in 1200 ms",
    "ticket 4096 closed",
    "no contacts here at all",
    "",
]

CORPUS: list[str] = (
    _EDGE_FRAGMENTS
    + [
        f"{email}{sep}{phone}"
        for email in SCRUB_PII_EMAILS
        for phone in SCRUB_PII_PHONES
        for sep in SCRUB_PII_SEPARATORS
    ]
    + [
        f"{phone}{sep}{email}"
        for email in SCRUB_PII_EMAILS
        for phone in SCRUB_PII_PHONES
        for sep in SCRUB_PII_SEPARATORS
    ]
    + [
        # the re-fire corner and its email-only/phone-only reductions, the
        # canonical rejection excerpt, and a nested phone-inside-email
        f"{frag} {frag}"
        for frag in ("a@b.co9@x.yz", "+1 415 557 8901ada@x.co", "+1 415 555 2671")
    ]
    + [
        "unknown candidate fungai.chetima@example.com called from +14155552671 twice",
        "user+14155552671@example.com",
        # The composition falsifier hypothesis found under the domestic
        # extension: adjacent addresses whose email tokens' digest tails
        # plus the following numbers would spell ten-digit runs — the
        # clean-boundary rule keeps the phone pass off them, and the
        # engines agree (a regression here is a token-digest mangle).
        "fungai.chetima@example.comfungai.chetima@example.com"
        "fungai.chetima@example.comread 4096 bytes in 1200 ms",
        "a@b.co 4096-1200-4096 x",
    ]
)

_RULES_LANES: list[list[str] | None] = [
    None,
    ["contact_email", "contact_phone"],
    ["contact_phone", "contact_email"],
    ["contact_email"],
    ["contact_phone"],
    ["api_keys"],
    [],
]

_SALT_LANES: list[str | None] = [None, "", "site-secret"]

# The domestic guard: whether tors's domestic matcher (the extension
# past the source's + anchored grammar) would fire anywhere in `text`.
# A faithful test-side mirror of the landed grammar: a FULL un-plussed
# class run of exactly ten Nd digits, or eleven with an ASCII leading
# '1', carrying at least one separator strictly between its first and
# last digit (an absorbed leading separator does not count), starting
# at a CLEAN boundary (the first char glued to neither `~` nor a lowercase
# a-f, the token-interior alphabet, unless a token span ends exactly
# there). Used only to route inputs between the parity lanes
# (conservative by design: an input this flags whose domestic shape the
# email pass then consumes still agrees between the engines, and is
# simply not asserted here). The clean-boundary clause is load-bearing:
# without it hex-glued runs (`job255128-4096`,
# `value~255-123-4567`) route to the extension lane even though both
# engines leave them untouched, hiding parity agreement. Token spans
# (`~` + 12 digest hex) are breakers, mirroring the phone scan: a run
# starting inside a digest resumes after the token, and the byte after a
# token is clean even when the digest ends hex-dirty — so an adjacent
# number routes to the extension lane instead of hiding as parity.
_TOKEN_INTERIOR = frozenset("~abcdef")
_TOKEN_HEX_LEN = 12
_DOMESTIC_SEPARATORS = "-. ()"


@cache
def _tors_is_nd_codepoint(cp: int) -> bool:
    """Whether tors's phone grammar treats `chr(cp)` as a digit,
    observed through tors itself (`+`-anchored probe) rather than the
    running interpreter's `unicodedata`: the crate's own `Nd` table pins
    Unicode 16.0.0 (distinct from `unicode-normalization`'s UCD 17.0.0
    normalization tables) while the interpreter may run an older UCD (80
    codepoints of skew on 3.12/13, 110 on 3.10), and the guard must follow
    the crate, not the interpreter. ASCII answers directly (the crate's fast
    path)."""
    if cp < 128:
        return chr(cp).isdigit()
    if 0xD800 <= cp <= 0xDFFF:
        return False  # lone surrogates: no class contains them (pinned)
    probe = "+" + chr(cp) * 8
    return tors.scrub_pii(probe, ["contact_phone"], salt="") != probe


def _is_nd(c: str) -> bool:
    return _tors_is_nd_codepoint(ord(c))


def _is_token_hex(ch: str) -> bool:
    return "0" <= ch <= "9" or "a" <= ch <= "f"


def _token_span_end_at(text: str, tilde: int) -> int | None:
    """End offset of the token span opening at `tilde`, or None."""
    if tilde >= len(text) or text[tilde] != "~":
        return None
    end = tilde + 1 + _TOKEN_HEX_LEN
    if end > len(text):
        return None
    if all(_is_token_hex(ch) for ch in text[tilde + 1 : end]):
        return end
    return None


def _token_span_containing(text: str, off: int) -> int | None:
    """End offset of the token span strictly covering `off`, or None."""
    for tilde in range(max(0, off - _TOKEN_HEX_LEN), min(off, len(text) - 1) + 1):
        if text[tilde] != "~":
            continue
        end = _token_span_end_at(text, tilde)
        if end is not None and tilde <= off < end:
            return end
    return None


def _token_ends_at(text: str, pos: int) -> bool:
    """Whether a token span ends exactly at `pos` (a clean boundary)."""
    return (
        pos >= 1 + _TOKEN_HEX_LEN
        and text[pos - 1 - _TOKEN_HEX_LEN] == "~"
        and all(_is_token_hex(ch) for ch in text[pos - _TOKEN_HEX_LEN : pos])
    )


_UUID_GROUP_WIDTHS = (8, 4, 4, 4, 12)


def _canonical_uuid_end_at(text: str, start: int) -> int | None:
    """End offset of the canonical RFC 4122 / 9562 UUID opening at
    `start`, or None — the twin of `pii_impl::canonical_uuid_end_at`:
    `8-4-4-4-12` groups of ASCII hex, hyphen separated, bounded on both
    sides by a non-ASCII-alphanumeric char. The boundary test is
    ASCII-only (`ch.isascii() and ch.isalnum()`), matching the byte-level
    check: `str.isalnum()` is true for `é`, so the shorter spelling would
    make this guard reject `é<uuid>` while tors leaves it bounded."""
    if start > 0:
        prev = text[start - 1]
        if prev.isascii() and prev.isalnum():
            return None
    i = start
    for group, width in enumerate(_UUID_GROUP_WIDTHS):
        if group:
            if text[i : i + 1] != "-":
                return None
            i += 1
        seg = text[i : i + width]
        if len(seg) < width or any(ch not in _ASCII_HEX for ch in seg):
            return None
        i += width
    if i < len(text):
        nxt = text[i]
        if nxt.isascii() and nxt.isalnum():
            return None
    return i


def _canonical_uuid_containing(text: str, off: int, min_start: int) -> int | None:
    """End offset of a canonical UUID covering `off` whose own start is at
    or after `min_start`, or None — the twin of
    `pii_impl::canonical_uuid_containing` (only the 36-char window that
    could hold such a start is tried)."""
    lo = max(off - 35, min_start)
    for start in range(lo, min(off, len(text) - 1) + 1):
        end = _canonical_uuid_end_at(text, start)
        if end is not None and off < end:
            return end
    return None


def _chained_to_canonical_uuid(
    text: str, last_digit: int, run_end: int, stopped_at_uuid: bool
) -> bool:
    """The twin of `pii_impl::chained_to_canonical_uuid`: the domestic run
    was cut at a canonical UUID opening after its last digit with no
    intervening space (`415-555-2671-<uuid>`)."""
    return stopped_at_uuid and last_digit >= 0 and " " not in text[last_digit + 1 : run_end]


def _is_ipv4_dotted_quad(s: str) -> bool:
    parts = s.split(".")
    if len(parts) != 4:
        return False
    return all(1 <= len(p) <= 3 and p.isascii() and p.isdigit() and int(p) <= 255 for p in parts)


def _is_iso_date_hour(s: str) -> bool:
    if len(s) < 13 or not (s[:4].isascii() and s[:4].isdigit()):
        return False
    sep = s[4]
    if sep not in "-." or s[7] != sep:
        return False
    if not (s[5:7].isascii() and s[5:7].isdigit() and 1 <= int(s[5:7]) <= 12):
        return False
    if not (s[8:10].isascii() and s[8:10].isdigit() and 1 <= int(s[8:10]) <= 31):
        return False
    mid = s[10:-2]
    hour = s[-2:]
    return (
        bool(mid)
        and all(ch == " " for ch in mid)
        and hour.isascii()
        and hour.isdigit()
        and int(hour) <= 23
    )


def _is_non_phone_domestic_shape(candidate: str) -> bool:
    """Mirror of `pii_impl::is_non_phone_domestic_shape`: reject ISO/log
    date-hour timestamps, dotted IPv4/netmask quads, and IPv4 + port pairs."""
    core = candidate.lstrip("-. ()")
    if _is_iso_date_hour(core):
        return True
    if core.startswith("1 "):
        if _is_iso_date_hour(core[1:].lstrip(" ")):
            return True
    if _is_ipv4_dotted_quad(core):
        return True
    if " " in core:
        ip_part, rest = core.split(" ", 1)
        port_part = rest.lstrip(" ")
        if (
            _is_ipv4_dotted_quad(ip_part)
            and 1 <= len(port_part) <= 5
            and port_part.isascii()
            and port_part.isdigit()
            and int(port_part) <= 65535
        ):
            return True
    return False


def _domestic_group_spans(
    text: str, run_start: int, run_end: int, chained_uuid_tail: bool
) -> list[tuple[int, int]]:
    """The width cut's group re-scan — the Python twin of
    `pii_impl::domestic_group_spans`: a maximal run wider than the NANP
    shapes may be several numbers BRIDGED BY A SPACE
    (`415-555-2671 415-555-2672`), and the width test spending it whole
    silently leaks every number in it. Walk the run once, cutting the
    groups the domestic grammar accepts: the digit count reaches
    exactly 10 (or 11 with an ASCII leading `1`) at a digit whose
    following separator run — up to the NEXT digit, or the run's end —
    carries a SPACE, or reaches the run's end (the idempotence
    contract, the transform's own cut rule — see its doc). The group
    carries a separator STRICTLY BETWEEN its first and last digit (the
    bare cut, re-checked on the space-trimmed span), and the group
    starts clean (the single-run clean-boundary rule, so digest
    composition stays impossible).
    `chained_uuid_tail` (see `_chained_to_canonical_uuid`) disables the
    run's-end arm: a prefix chained to a canonical UUID is part of that
    identifier, not a number.
    Overshoot re-anchors at the first space after a digit since the group
    start (discarding only the leading residue token without skipping
    internal spaces of a following phone), or advances forward past the
    unspaced token to the next space (or `run_end`) when none was seen
    so dash-chained identifiers never re-anchor mid-token. Every rewind
    discards at least one digit and every attempt scans at most 12 digits
    before cutting or overshooting, so the pass stays linear.
    A REJECTED ASCII-`1`-led 10-digit group bridged to more digits stays
    unspent: the bridged 11th digit can still complete the 11-digit NANP
    shape, and spending the rejection would leave a residue pass 2
    re-anchors as a fresh leading-`1` run (breaking idempotence). Of the
    rejection reasons only the clean start cannot change by growing the
    group (it reads the char left of the group), so the separator and
    non-phone-shape checks are simply re-evaluated at the 11th digit;
    a rejected 11-digit group spends as before (no wider NANP shape
    exists). The stale rewind anchor is cleared, and the bridge space
    past digit 10 — strictly after the rejected group — re-records it,
    so an overshoot rewinds past that group, never into it."""
    spans: list[tuple[int, int]] = []
    # Group 1 starts where the single-run match would (leading spaces
    # are word separation); a later group starts after the previous
    # group's last digit, its own bridge spaces skipped.
    gs = run_start
    while gs < run_end and text[gs] == " ":
        gs += 1
    count = 0
    first: str | None = None
    first_digit_end = gs
    first_space: int | None = None
    i = gs
    while i < run_end:
        c = text[i]
        if _is_nd(c):
            i += 1
            count += 1
            if first is None:
                first = c
                first_digit_end = i
            complete = count == 10 or (count == 11 and first == "1")
            if complete:
                # The separator run after the completing digit, up to the
                # next digit or the run's end.
                e = i
                while e < run_end and not _is_nd(text[e]):
                    e += 1
                bridged = e < run_end and " " in text[i:e]
                if bridged or (e == run_end and not chained_uuid_tail):
                    # Candidate group [gs, i): trim its leading spaces, then
                    # the two cuts on the trimmed span.
                    s = gs
                    while s < i and text[s] == " ":
                        s += 1
                    clean = (
                        s == 0
                        or text[s - 1] not in _TOKEN_INTERIOR
                        or _token_ends_at(text, s)
                    )
                    if (
                        any(
                            ch in _DOMESTIC_SEPARATORS
                            for ch in text[first_digit_end:i]
                        )
                        and clean
                        and not _is_non_phone_domestic_shape(text[s:i])
                    ):
                        spans.append((s, i))
                    elif count == 10 and first == "1" and bridged and clean:
                        # Unspent: the bridged 11th digit can still complete
                        # the 11-digit shape (see the doc). The bridge space
                        # re-records the rewind anchor past this group.
                        first_space = None
                        continue
                    # Spent: the next group starts past the bridge spaces.
                    j = i
                    while j < run_end and text[j] == " ":
                        j += 1
                    gs, i, count, first, first_digit_end, first_space = (
                        j,
                        j,
                        0,
                        None,
                        j,
                        None,
                    )
                    continue
            if count == 12 or (count == 11 and first != "1"):
                if first_space is not None:
                    anchor = first_space
                else:
                    k = i
                    while k < run_end and text[k] != " ":
                        k += 1
                    anchor = k
                while anchor < run_end and text[anchor] == " ":
                    anchor += 1
                gs, i, count, first, first_digit_end, first_space = (
                    anchor,
                    anchor,
                    0,
                    None,
                    anchor,
                    None,
                )
        elif c in _DOMESTIC_SEPARATORS:
            if c == " " and count > 0 and first_space is None:
                first_space = i + 1
            i += 1
        else:
            break  # not class material: the run ended (defensive)
    return spans


def has_domestic_shape(text: str) -> bool:
    i = 0
    n = len(text)
    # The transform's emitted frontier: the end of the last match it
    # emitted. A canonical UUID is intact material only from here on —
    # a `+`-led match can consume its opening groups — so the UUID skip
    # below is bounded by it exactly as the pass is.
    emitted = 0
    while i < n:
        if text[i] == "~":
            end = _token_span_end_at(text, i)
            if end is not None:
                i = end
                continue
        c = text[i]
        if _is_nd(c) or c in _DOMESTIC_SEPARATORS:
            run_start = i
            covering = _token_span_containing(text, run_start)
            if covering is not None:
                i = covering
                continue
            plussed = run_start > 0 and text[run_start - 1] == "+"
            if not plussed:
                uuid_end = _canonical_uuid_containing(text, run_start, emitted)
                if uuid_end is not None:
                    i = uuid_end
                    continue
            j = i
            digits = 0
            first_digit: str | None = None
            first_digit_end = run_start
            last_digit = -1
            last_digit_char_idx = 0
            char_idx = 0
            starts_with_digit = False
            stopped_at_uuid = False
            while j < n and (_is_nd(text[j]) or text[j] in _DOMESTIC_SEPARATORS):
                nd = _is_nd(text[j])
                if nd and not plussed and _canonical_uuid_end_at(text, j) is not None:
                    stopped_at_uuid = True
                    break
                if char_idx == 0:
                    starts_with_digit = nd
                if nd:
                    digits += 1
                    if first_digit is None:
                        first_digit = text[j]
                        first_digit_end = j + 1
                    last_digit = j
                    last_digit_char_idx = char_idx
                char_idx += 1
                j += 1
            if plussed:
                # The international grammar's true test: consumed silently
                # (the lanes that pin it are the parity lanes), but it
                # moves the emitted frontier.
                if starts_with_digit and last_digit_char_idx >= 7:
                    emitted = last_digit + 1
                i = j
                continue
            chained = _chained_to_canonical_uuid(text, last_digit, j, stopped_at_uuid)
            if (digits == 10 or (digits == 11 and first_digit == "1")) and not chained:
                k = run_start
                while k < n and text[k] == " ":
                    k += 1
                if any(
                    ch in _DOMESTIC_SEPARATORS for ch in text[first_digit_end:last_digit]
                ):
                    clean = (
                        k == 0
                        or text[k - 1] not in _TOKEN_INTERIOR
                        or _token_ends_at(text, k)
                    )
                    if clean and not _is_non_phone_domestic_shape(text[k : last_digit + 1]):
                        return True
            # The width cut spent this run whole: the group re-scan —
            # space-bridged pairs each match (routed to the extension
            # lane, where the pins live); the bare/id/dash-chain
            # neighbors yield no group and stay in this lane.
            if _domestic_group_spans(text, run_start, j, chained):
                return True
            i = j
        else:
            i += 1
    return False


def _both_lane_has_domestic_shape(text: str, salt: str | None) -> bool:
    """The BOTH-lane router: the matcher runs on the EMAIL-PASS OUTPUT,
    not the input — the email local removal can trim a too-long digit run
    into exactly 10 (or 11-with-1), e.g. `1415 555 2671 12345a@b.co`
    (16 digits in, a phone shape out). Guarding the input alone routes
    those to the parity lane where tors scrubs and the oracle leaves.
    The email-pass spelling here is the reference transcription (the
    email grammar is parity-pinned), at the lane's own salt (digests
    shape the composition). Conservative on both sides: input-flagged
    shapes the email pass consumes still skip."""
    if has_domestic_shape(text):
        return True
    email_pass = reference_scrub_pii(text, ["contact_email"], salt=salt)
    return has_domestic_shape(email_pass)


# The api-key guard: whether tors's keys rule (the credential extension
# past the source's two-rule contact contract) would fire anywhere in
# `text`. A faithful test-side mirror of the landed grammar — the family
# table longest-prefix-first with fall-through, the maximal tail run in
# the family's own charset (the shared [A-Za-z0-9_-] for most, [0-9A-Z]
# for the AWS pair, [A-Za-z0-9+/=] for the Azure marker), the
# prefix-boundary rule, three-state (`blocked`: a prefix glued to a
# preceding word char is mid-token, the `xak-` cut; `hyphen`: a literal
# `-` admits only the rows flagged hyphen-permitted; `clean`: everything
# else — the escape arms (%XX, \uXXXX, \xHH, \NNN octal, \X) and the PEM
# carve-out aside: a complete escape sequence or a `-----BEGIN ` head
# after a dash run or shared close IS a clean boundary, the formatting
# material being armor, not a word), the JWT
# marker scoping, and the PEM span (both markers, same words) —
# used only to route inputs between the lanes, the same posture as
# `has_domestic_shape`. The scanner's first-byte dispatch is a pure
# optimization and is deliberately NOT mirrored: every family prefix is
# tried at every non-blocked position, which is behaviorally identical and
# one less thing to drift. Each row is `(head, tail, allows_hyphen_left)`
# where `tail` is the
# table's tail shapes: `_R(min, charset)` is one maximal run,
# `_S(width, delim, min, charset)` is an exact-width run, one delimiter
# byte, then a minimum-width run, and `_G(min, unconditional_min, charset)`
# is one maximal run carrying the urlsafe guard (`unconditional_min` is the
# legacy width past which the guard does not apply; `None` guards every
# width). The row set is
# `pii_impl::KEY_GRAMMARS`.
def _R(min_tail: int, charset: frozenset[str]) -> tuple:
    return ("run", min_tail, charset)


def _G(min_tail: int, unconditional_min: int | None, charset: frozenset[str]) -> tuple:
    return ("guarded", min_tail, unconditional_min, charset)


def _S(
    width: int, delim: str, min_tail: int, first: frozenset[str], second: frozenset[str]
) -> tuple:
    return ("split", width, delim, min_tail, first, second)


_KEY_TAIL = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
)
# The per-family tail alphabets past the shared charset: the AWS
# access-key ID alphabet (uppercase + digits — no lowercase anywhere in
# it), the Azure connection-string secret alphabet (base64 plus the
# padding/trailing `=`), the plain alphanumeric vendor tail (no
# separator, so identifier-shaped prose never matches), the Airtable hex
# secret, and the two Standard Webhooks spellings (`whsec_` accepts the
# `_`/`-` characters Stripe's non-base64 secrets carry; `whsk_` is
# strict base64). Every other prefix family — xai-, ya29., the JWT
# segments included — runs on the shared charset above.
_KEY_TAIL_AWS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
_KEY_TAIL_AZURE = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="
)
_KEY_TAIL_ALNUM = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)
_KEY_TAIL_HEX = frozenset("0123456789abcdefABCDEF")
_KEY_TAIL_WHSEC = _KEY_TAIL_AZURE | {"_", "-"}
_KEY_FAMILIES: tuple[tuple[str, tuple, bool], ...] = (
    ("_gitlab_session=", _R(40, _KEY_TAIL_AZURE), True),
    ("github_pat_", _R(22, _KEY_TAIL), True),
    ("sk-svcacct-", _R(20, _KEY_TAIL), True),
    ("AccountKey=", _R(40, _KEY_TAIL_AZURE), True),
    ("sk-proj-", _R(20, _KEY_TAIL), True),
    ("sk_live_", _R(24, _KEY_TAIL_ALNUM), True),
    ("sk_test_", _R(24, _KEY_TAIL_ALNUM), True),
    ("sk-ant-", _R(20, _KEY_TAIL), True),
    ("azxdev_", _R(20, _KEY_TAIL), True),
    ("glpat-", _R(20, _KEY_TAIL), True),
    ("glagent-", _R(20, _KEY_TAIL), True),
    ("glsoat-", _R(20, _KEY_TAIL), True),
    ("glrtr-", _R(20, _KEY_TAIL), True),
    ("glcbt-", _R(20, _KEY_TAIL), True),
    ("glptt-", _R(20, _KEY_TAIL), True),
    ("glimt-", _R(20, _KEY_TAIL), True),
    ("gloas-", _R(20, _KEY_TAIL), True),
    ("glft-", _R(20, _KEY_TAIL), True),
    ("gldt-", _R(20, _KEY_TAIL), True),
    ("glrt-", _R(20, _KEY_TAIL), True),
    ("glwt-", _R(20, _KEY_TAIL), True),
    ("glffct-", _R(20, _KEY_TAIL), True),
    ("ya29.", _R(20, _KEY_TAIL), True),
    ("ghp_", _R(36, _KEY_TAIL), True),
    ("gho_", _R(36, _KEY_TAIL), True),
    ("ghu_", _R(36, _KEY_TAIL), True),
    ("ghs_", _R(36, _KEY_TAIL), True),
    ("ghr_", _R(36, _KEY_TAIL), True),
    ("gsk_", _R(20, _KEY_TAIL_ALNUM), True),
    ("AIza", _R(35, _KEY_TAIL), True),
    ("AKIA", _R(16, _KEY_TAIL_AWS), True),
    ("ASIA", _R(16, _KEY_TAIL_AWS), True),
    ("A3T", _R(17, _KEY_TAIL_AWS), True),
    ("AGPA", _R(16, _KEY_TAIL_AWS), True),
    ("AIDA", _R(16, _KEY_TAIL_AWS), True),
    ("AIPA", _R(16, _KEY_TAIL_AWS), True),
    ("ANPA", _R(16, _KEY_TAIL_AWS), True),
    ("ANVA", _R(16, _KEY_TAIL_AWS), True),
    ("AROA", _R(16, _KEY_TAIL_AWS), True),
    ("xai-", _R(20, _KEY_TAIL), False),
    ("fw-", _R(20, _KEY_TAIL), False),
    ("fw_", _R(20, _KEY_TAIL), True),
    ("ak-", _R(20, _KEY_TAIL), False),
    ("wk-", _R(20, _KEY_TAIL), False),
    ("wd-", _R(43, _KEY_TAIL), False),
    ("w-", _G(32, 43, _KEY_TAIL), False),
    ("wa-", _G(32, None, _KEY_TAIL), False),
    ("whsec_", _R(24, _KEY_TAIL_WHSEC), True),
    ("whsk_", _R(24, _KEY_TAIL_AZURE), True),
    ("cn-", _S(12, ".", 43, _KEY_TAIL, _KEY_TAIL), False),
    ("cn-", _R(20, _KEY_TAIL), False),
    ("npm_", _R(36, _KEY_TAIL_ALNUM), True),
    ("hf_", _R(20, _KEY_TAIL_ALNUM), True),
    ("SG.", _S(22, ".", 43, _KEY_TAIL, _KEY_TAIL), True),
    ("pypi-AgE", _R(50, _KEY_TAIL), True),
    ("pat", _S(14, ".", 64, _KEY_TAIL_ALNUM, _KEY_TAIL_HEX), True),
    ("pk_live_", _R(24, _KEY_TAIL_ALNUM), True),
    ("pk_test_", _R(24, _KEY_TAIL_ALNUM), True),
    ("rk_live_", _R(24, _KEY_TAIL_ALNUM), True),
    ("rk_test_", _R(24, _KEY_TAIL_ALNUM), True),
    ("sk-", _R(20, _KEY_TAIL), False),
)
_PEM_WORD_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)
_ASCII_HEX = frozenset("0123456789abcdefABCDEF")
_ASCII_DIGITS = frozenset("0123456789")
_ASCII_UPPER = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_ASCII_LOWER = frozenset("abcdefghijklmnopqrstuvwxyz")
_ASCII_OCTAL = frozenset("01234567")
_BEARER_MARKER = "Bearer eyJ"


def _tail_run_end(text: str, at: int, charset: frozenset[str]) -> int:
    """The maximal run of `charset` at `at`, cut at a PEM BEGIN head —
    no non-PEM tail may consume one (`pii_impl`'s `PEM_BEGIN_HEAD`):
    swallowing the head leaves the block unanchored and its body
    verbatim."""
    n = len(text)
    j = at
    while j < n and text[j] in charset:
        if text[j] == "-" and text.startswith(_PEM_BEGIN, j):
            break
        j += 1
    return j


def _is_canonical_uuid_tail(tail: str) -> bool:
    """A bare canonical `8-4-4-4-12` ASCII-hex UUID, case-insensitive: the
    tail's own end bounds it on both sides, so `_canonical_uuid_end_at`'s
    edge test passes by construction."""
    return _canonical_uuid_end_at(tail, 0) == len(tail)


def _is_urlsafe_token_tail(tail: str) -> bool:
    """The urlsafe guard on a maximal key-charset tail, the twin of
    `pii_impl::is_urlsafe_token_tail`: not all hex, not a canonical UUID, one
    segment carrying both a lowercase and a segment-internal uppercase
    letter, and either a digit or an adjacent uppercase pair. The UUID shape
    check is fixed-width; the other conditions read one pass."""
    all_hex = True
    has_digit = False
    has_upper_pair = False
    prev_upper = False
    seg_lower = False
    seg_inner_upper = False
    seg_first = True
    mixed_segment = False
    for ch in tail:
        if ch in "-_":
            mixed_segment = mixed_segment or (seg_lower and seg_inner_upper)
            seg_lower = False
            seg_inner_upper = False
            seg_first = True
            prev_upper = False
            all_hex = False
            continue
        all_hex = all_hex and ch in _ASCII_HEX
        has_digit = has_digit or ch in _ASCII_DIGITS
        upper = ch in _ASCII_UPPER
        has_upper_pair = has_upper_pair or (prev_upper and upper)
        prev_upper = upper
        if ch in _ASCII_LOWER:
            seg_lower = True
        elif upper and not seg_first:
            seg_inner_upper = True
        seg_first = False
    mixed_segment = mixed_segment or (seg_lower and seg_inner_upper)
    return (
        not all_hex
        and not _is_canonical_uuid_tail(tail)
        and mixed_segment
        and (has_digit or has_upper_pair)
    )


def _tail_end(text: str, at: int, tail: tuple) -> int | None:
    """The end offset of one table row's tail at `at`, or None: the
    char-space twin of the shared table's tail matcher."""
    if tail[0] == "run":
        _, min_tail, charset = tail
        j = _tail_run_end(text, at, charset)
        return j if j - at >= min_tail else None
    if tail[0] == "guarded":
        _, min_tail, unconditional_min, charset = tail
        j = _tail_run_end(text, at, charset)
        width = j - at
        if width < min_tail:
            return None
        if unconditional_min is not None and width >= unconditional_min:
            return j
        return j if _is_urlsafe_token_tail(text[at:j]) else None
    _, width, delim, min_tail, first, second = tail
    j = _tail_run_end(text, at, first)
    if j - at != width or j >= len(text) or text[j] != delim:
        return None
    k = _tail_run_end(text, j + 1, second)
    return k if k - (j + 1) >= min_tail else None


def _slack_span_at(text: str, start: int) -> int | None:
    """The Slack family at one position: case-insensitive `xox[abprso]-`,
    one-or-more (digit-run + `-`) sections, then a maximal alphanumeric
    final run (a digit run not followed by a dash opens that final run).
    """
    if start + 5 > len(text) or text[start + 4] != "-":
        return None
    head = text[start : start + 4].lower()
    if len(head) != 4 or head[0] != "x" or head[1] != "o" or head[2] != "x":
        return None
    if head[3] not in "abprso" and head[3] != "\u017f":
        return None
    i = start + 5
    sections = 0
    while True:
        digit_start = i
        while i < len(text) and text[i] in "0123456789":
            i += 1
        if i == digit_start:
            break
        if i >= len(text) or text[i] != "-":
            i = digit_start
            break
        i += 1
        sections += 1
    if sections == 0:
        return None
    final_start = i
    while i < len(text) and text[i].isascii() and text[i].isalnum():
        i += 1
    return i if i > final_start else None


def _jwt_span_at(text: str, start: int) -> int | None:
    """The JWT family at one position: case-insensitive `Bearer` plus ASCII
    whitespace `[ \\t\\r\\n]+` and `eyJ`, then three maximal `[A-Za-z0-9_-]+`
    segments, single-dot separated (the marker consumed the first segment's
    `eyJ` head, so the grammar needs at least one more charset char before the
    first dot — the degenerate `Bearer eyJ.a.b` is a non-match). The end
    offset, or None."""
    if text[start : start + 6].lower() != "bearer":
        return None
    i = start + 6
    while i < len(text) and text[i] in " \t\r\n":
        i += 1
    if i == start + 6 or not text.startswith("eyJ", i):
        return None
    i += 3
    for seg in range(3):
        run_start = i
        while i < len(text) and text[i] in _KEY_TAIL:
            if text[i] == "-" and text.startswith(_PEM_BEGIN, i):
                break
            i += 1
        if i == run_start:
            return None
        if seg < 2:
            if i >= len(text) or text[i] != ".":
                return None
            i += 1
    return i


_PEM_BEGIN = "-----BEGIN "
_PEM_CLOSE = " PRIVATE KEY-----"


def _pem_span_at(text: str, start: int) -> int | None:
    """The PEM family at one position: `-----BEGIN [words] PRIVATE
    KEY-----`, any bytes (newlines included), then `-----END [the same
    words] PRIVATE KEY-----` — `[words]` zero or more `[A-Za-z0-9]+`
    runs, single-space separated (a doubled-space or non-alnum
    spelling never opens a block; the ZERO-word spelling is RFC 7468
    section 4's PKCS#8 label). Both markers required: an
    unterminated BEGIN or mismatched END words is a non-match, and the
    whole block is the one span. The end offset, or None."""
    if not text.startswith(_PEM_BEGIN, start):
        return None
    words_at = start + len(_PEM_BEGIN)
    zero_word_head = "PRIVATE KEY-----"
    if text.startswith(zero_word_head, words_at):
        words = ""
        body_at = words_at + len(zero_word_head)
    else:
        close = text.find(_PEM_CLOSE, words_at)
        if close < 0:
            return None
        words = text[words_at:close]
        parts = words.split(" ")
        if any(part == "" or any(c not in _PEM_WORD_CHARS for c in part) for part in parts):
            return None
        body_at = close + len(_PEM_CLOSE)
    # The END marker: `-----END ` + the same words + the close. A
    # ZERO-word label's close has no word to separate from, so the one
    # space after `-----END` is the close's own.
    marker = "-----END " + words + _PEM_CLOSE if words else "-----END" + _PEM_CLOSE
    end = text.find(marker, body_at)
    if end < 0:
        return None
    return end + len(marker)


def _pem_head_carve(text: str, i: int) -> bool:
    """Whether `i` opens a `-----BEGIN ` head — the mirror of
    pem_begin_head_at: any `-----BEGIN ` literal is a clean boundary
    past the word-glue rule (a previous block's close armor, a shared
    close, or a vendor token's tail are one class). It only opens the
    boundary; the block grammar `_pem_span_at` checks downstream still
    requires both markers with the same words."""
    return text.startswith(_PEM_BEGIN, i)


def _backslash_run_before(text: str, at: int) -> int:
    """The run of backslashes ending just before `at` (never crossing
    the string start) — the mirror of backslash_run_before, the
    odd-backslash discipline's counter."""
    run = 0
    while run < at and text[at - 1 - run] == "\\":
        run += 1
    return run


def _escape_ends_before(text: str, pos: int) -> bool:
    """Whether the key-charset char at `pos - 1` ends a complete escape
    sequence — the str-space mirror of `escape_ends_before`, the same
    grammar one arm per row: `%XX` (`%` + two hex digits), `\\uXXXX`
    (`\\` `u` + four hex digits, no odd-backslash recount — the
    documented released over-trigger), `\\UHHHHHHHH` (`\\` `U` + eight
    hex digits, the same position-pinned discipline), `\\xHH` (`\\` `x`
    + two hex digits, the backslash run before the `x` ODD), `\\NNN`
    (`\\` + 1-3 octal digits, maximal munch, the run ending exactly here
    and the backslash run before it ODD), and `\\X` (any char after an
    ODD backslash run). The impl is bytes and this is str — the escape
    grammar is ASCII-only, so every arm's offsets agree between byte
    and char indices, the way the file's other transcriptions treat
    the units (each grammar answers in its own space; only the ASCII
    literals the two share are compared). A complete escape directly
    before a head is a CLEAN boundary; a partial escape is not."""
    if (
        pos >= 3
        and text[pos - 3] == "%"
        and text[pos - 2] in _ASCII_HEX
        and text[pos - 1] in _ASCII_HEX
    ):
        return True
    if (
        pos >= 6
        and text[pos - 6] == "\\"
        and text[pos - 5] == "u"
        and all(ch in _ASCII_HEX for ch in text[pos - 4 : pos])
    ):
        return True
    if (
        pos >= 10
        and text[pos - 10] == "\\"
        and text[pos - 9] == "U"
        and all(ch in _ASCII_HEX for ch in text[pos - 8 : pos])
    ):
        return True
    if (
        pos >= 4
        and text[pos - 4] == "\\"
        and text[pos - 3] == "x"
        and text[pos - 2] in _ASCII_HEX
        and text[pos - 1] in _ASCII_HEX
        and _backslash_run_before(text, pos - 3) % 2 == 1
    ):
        return True
    digits = 0
    # Four digits already prove maximal-munch refusal; do not rescan the run.
    while digits < pos and digits <= 3 and text[pos - 1 - digits] in _ASCII_OCTAL:
        digits += 1
    if (
        digits in (1, 2, 3)
        and digits < pos
        and text[pos - 1 - digits] == "\\"
        and _backslash_run_before(text, pos - digits) % 2 == 1
    ):
        return True
    return _backslash_run_before(text, pos - 1) % 2 == 1


def _ansi_csi_ends_before(text: str, pos: int) -> bool:
    """Whether the key-charset char at `pos - 1` ends an ANSI CSI escape
    sequence (`ESC [ params final`) — the raw-ESC arm, the mirror of
    `ansi_csi_ends_before`: the final char U+0040..U+007E, the walk back
    over the parameter/intermediate class U+0020..U+003F, and the `ESC [`
    head directly before the walked run (a `[` in prose without the ESC
    byte never carves)."""
    if not ("\u0040" <= text[pos - 1] <= "\u007e"):
        return False
    j = pos - 1
    while j > 0 and "\u0020" <= text[j - 1] <= "\u003f":
        j -= 1
    return j >= 2 and text[j - 1] == "[" and text[j - 2] == "\u001b"


def _key_left_boundary(text: str, i: int) -> str:
    """Mirror of `pii_impl::key_left_boundary`."""
    if i == 0 or text[i - 1] not in _KEY_TAIL:
        return "clean"
    if (
        _escape_ends_before(text, i)
        or _ansi_csi_ends_before(text, i)
        or _pem_head_carve(text, i)
    ):
        return "clean"
    return "hyphen" if text[i - 1] == "-" else "blocked"


def has_api_key_shape(text: str) -> bool:
    n = len(text)
    for i in range(n):
        boundary = _key_left_boundary(text, i)
        if boundary == "blocked":
            continue  # a mid-token prefix: the boundary rule
        for prefix, tail, allows_hyphen_left in _KEY_FAMILIES:
            if boundary == "hyphen" and not allows_hyphen_left:
                continue
            if not text.startswith(prefix, i):
                continue
            if _tail_end(text, i + len(prefix), tail) is not None:
                return True
            # a too-short tail falls through to the shorter heads this
            # boundary admits
        if _slack_span_at(text, i) is not None:
            return True
        if boundary == "clean" and _jwt_span_at(text, i) is not None:
            return True
        if boundary == "clean" and _pem_span_at(text, i) is not None:
            return True
    return False


def _both_lane_diverges(text: str, salt: str | None) -> bool:
    """The BOTH-rules router, both extensions at once: key shapes guard
    on the INPUT (the keys pass runs BEFORE the email pass, so a key-free
    input leaves it the identity and the email-pass output the domestic
    guard inspects is the same both engines produce), and the domestic
    matcher still guards on the EMAIL-PASS OUTPUT per the existing
    design. Key-bearing rows pin in TestApiKeyExtension instead."""
    if has_api_key_shape(text):
        return True
    return _both_lane_has_domestic_shape(text, salt)


@pytest.mark.parametrize("salt", _SALT_LANES, ids=["default-salt", "unsalted", "custom-salt"])
@pytest.mark.parametrize("text", CORPUS, ids=[f"corpus-{i}" for i in range(len(CORPUS))])
def test_quoted_pin_parity(text: str, salt: str | None) -> None:
    """The CI oracle lane, every rule at the canonical order: every corpus
    shape at every salt spelling — tors's documented unified default
    tag, the
    unsalted source-parity spelling, and a caller secret. Domestic-bearing
    and key-bearing inputs route to their extension lanes (the source has
    no domestic or key grammar to be parity-checked against)."""
    if _both_lane_diverges(text, salt):
        pytest.skip("domestic or api-key shape: pinned in the extension lanes, not the parity lane")
    assert tors.scrub_pii(text, salt=salt) == reference_scrub_pii(text, salt=salt)


def _rules_lane_diverges(text: str, rules: list[str] | None) -> bool:
    """The rules-lane router: lanes where api_keys is active (None and
    any set naming it) route key shapes on the input — the keys pass runs
    before the email pass, so input-guarding suffices; BOTH-rules lanes
    (None and both contact orders) still route the domestic matcher on
    the email-pass output, the existing design; single-rule lanes keep
    the input guard (the identity lane skips nothing extra: the existing
    conservative posture)."""
    wanted = None if rules is None else set(rules)
    if (wanted is None or "api_keys" in wanted) and has_api_key_shape(text):
        return True
    if wanted is None or wanted == {"contact_email", "contact_phone"}:
        return _both_lane_has_domestic_shape(text, "")
    return has_domestic_shape(text)


@pytest.mark.parametrize("rules", _RULES_LANES, ids=lambda r: f"rules-{r}")
@pytest.mark.parametrize("text", CORPUS, ids=[f"corpus-{i}" for i in range(len(CORPUS))])
def test_quoted_pin_rules_parity(text: str, rules: list[str] | None) -> None:
    """The rules lanes over the unsalted spelling (the source chain's own
    digest): the canonical None order, both contact orders, each subset,
    and the identity — the last one pinning that the oracle and tors
    agree on doing nothing."""
    if _rules_lane_diverges(text, rules):
        pytest.skip("domestic or api-key shape: pinned in the extension lanes, not the parity lane")
    assert tors.scrub_pii(text, rules, salt="") == reference_scrub_pii(text, rules, salt="")


# Structured-random compositions from the zoo pieces: contact material,
# grammar edges, and inert filler interleaved, the shape real error
# excerpts have (contacts embedded in prose with stray digits and
# separators around them). Non-ASCII pieces built from codepoints (the
# reference.py pure-ASCII-source idiom): inert prose accents, and Nd
# digits from three scripts — Arabic-Indic, fullwidth, Devanagari.
_ELLIPSIS = chr(0x2026)
_E_ACUTE = chr(0x00E9)
_BOLD_DIGITS = "".join(chr(0x1D7CE + i) for i in range(3))
_SEGMENTED_DIGIT = chr(0x1FBF7)  # legacy-computing segmented seven: Nd, not No
_INERT = ["ok", "ticket", "4096", "1200 ms", "x", _ELLIPSIS, "caf" + _E_ACUTE]
_ND_DIGITS = [chr(0x0661), chr(0xFF19), chr(0x0968)]
_PIECES = (
    list(SCRUB_PII_EMAILS)
    + list(SCRUB_PII_PHONES)
    + list(SCRUB_PII_SEPARATORS)
    + _EDGE_FRAGMENTS
    + _INERT
    + _ND_DIGITS
    + [_BOLD_DIGITS, _SEGMENTED_DIGIT]
    + ["@", ".", "+", "~", "9", "-"]
)

_composed_text = st.lists(st.sampled_from(_PIECES), min_size=0, max_size=25).map("".join)


class TestHypothesisDifferential:
    @pytest.mark.parametrize("salt", _SALT_LANES, ids=["default-salt", "unsalted", "custom-salt"])
    @given(text=_composed_text)
    @settings(max_examples=300, deadline=None)
    def test_both_rules_match_the_quoted_pin(self, text: str, salt: str | None) -> None:
        assume(not _both_lane_diverges(text, salt))
        assert tors.scrub_pii(text, salt=salt) == reference_scrub_pii(text, salt=salt)

    @pytest.mark.parametrize(
        "rules",
        [["contact_email"], ["contact_phone"], ["api_keys"], []],
        ids=["email", "phone", "keys", "identity"],
    )
    @given(text=_composed_text)
    @settings(max_examples=150, deadline=None)
    def test_rule_subsets_match_the_quoted_pin(self, text: str, rules: list[str]) -> None:
        assume(not _rules_lane_diverges(text, rules))
        assert tors.scrub_pii(text, rules, salt="") == reference_scrub_pii(text, rules, salt="")

    @given(text=_composed_text)
    @settings(max_examples=200, deadline=None)
    def test_scrubbing_twice_converges(self, text: str) -> None:
        twice = tors.scrub_pii(tors.scrub_pii(text, salt=""), salt="")
        assert tors.scrub_pii(twice, salt="") == twice


# --- Fuzz-invariant ports (fuzz/fuzz_targets/pii.rs, hypothesis spelling) ------
#
# The fuzz target asserts two structural invariants the differential lanes
# above do not: (a) no match of the INPUT survives verbatim into the
# converged (twice-scrubbed) output, and (b) the converged output is a
# fixed point (a third pass is the identity object). The tests below are
# the Python port of exactly those two asserts, over the same composed
# alphabet plus a domestic-seeded strategy (below) so the domestic
# extension is covered too.


def _input_contacts_present_in(text: str) -> list[str]:
    """Contact pieces of the zoo present verbatim in `text`."""
    return [p for p in list(SCRUB_PII_EMAILS) + list(SCRUB_PII_PHONES) if p in text]


class TestFuzzInvariantPorts:
    @given(text=_composed_text)
    @settings(max_examples=200, deadline=None)
    def test_no_input_match_survives_convergence(self, text: str) -> None:
        once = tors.scrub_pii(text, salt="")
        twice = tors.scrub_pii(once, salt="")
        # The converged output is a fixed point (fuzz: third pass Borrowed).
        assert tors.scrub_pii(twice, salt="") == twice
        # Any contact piece the first pass removed must stay gone
        # (fuzz: any_survivor over the converged output).
        for contact in _input_contacts_present_in(text):
            if contact not in once:
                assert contact not in twice, contact

    @given(text=_composed_text)
    @settings(max_examples=150, deadline=None)
    def test_phone_only_converges_without_survivors(self, text: str) -> None:
        once = tors.scrub_pii(text, ["contact_phone"], salt="")
        assert tors.scrub_pii(once, ["contact_phone"], salt="") == once
        for contact in [p for p in SCRUB_PII_PHONES if p in text]:
            if contact not in once:
                assert contact not in tors.scrub_pii(once, ["contact_phone"], salt="")


# Domestic-seeded convergence is defined after the extension lane
# (it seeds from _DOMESTIC_CASES); see TestDomesticSeededConvergence.


# --- The extension lane: the domestic matcher past the source -----------------
#
# The source's phone grammar is + anchored, so it leaves every un-plussed
# digit run untouched. tors scrubs the NANP shapes (maintainer-directed),
# with the discipline rules tests/test_scrub_pii.py pins in full. This lane
# pins the DELIBERATE divergence in both directions — the oracle must
# leave the shape, tors must scrub exactly the span — so a regression on
# either side of the extension fails with its own name on it.


_DOMESTIC_CASES: list[tuple[str, str]] = [
    # (input, the span tors scrubs)
    ("(415) 555-2671", "(415) 555-2671"),
    ("415-555-2671", "415-555-2671"),
    ("415.555.2671", "415.555.2671"),
    ("415 555 2671", "415 555 2671"),
    ("1-415-555-2671", "1-415-555-2671"),
    ("1 (415) 555-2671", "1 (415) 555-2671"),
    ("1 415 555 2671", "1 415 555 2671"),
    ("1415 555 2671", "1415 555 2671"),
    ("call 415-555-2671 ok", "415-555-2671"),
    ("415-555-2671 x1234", "415-555-2671"),
    ("(415)5551234", "(415)5551234"),
    ("x -415-555-2671", "-415-555-2671"),
]

_DOMESTIC_NON_MATCHES: list[str] = [
    # The discipline cuts, shared by BOTH engines (parity on the
    # non-matches too): bare runs, wrong widths, wrong leading digit.
    "4155552671",
    "14155552671",
    "order 1234567890 closed",
    "415-555-267",
    "415-555-267123",
    "415-555-2671-555-123-4567",
    "915-555-26712",
    # Canonical RFC 4122 / 9562 UUIDs (the domestic breaker): a UUID's
    # head digits are not a phone, and neither is a prefix chained to one
    # (the residual documented in docs/api.md), for every separator the
    # chained check must survive.
    "96964210-92db-4a47-b4e4-861204680757",
    "415-555-2671-96964210-92db-4a47-b4e4-861204680757",
    "415.555.2671.96964210-92db-4a47-b4e4-861204680757",
    "415 555 2671(96964210-92db-4a47-b4e4-861204680757",
    "415-555-2671)96964210-92db-4a47-b4e4-861204680757",
    # Non-phone domestic shapes excluded by `_is_non_phone_domestic_shape`:
    # ISO timestamps, IPv4 + port pairs, and date + hour prefixes.
    "2024-01-15 12:34:56",
    "127.0.0.1 8080",
    "2026-12-05 14",
    # A bare id behind a leading structural separator: the absorbed `-`,
    # `.`, `(` or `)` is not a separator BETWEEN digits.
    "order-1234567890",
    "backup-1700000000.tar.gz",
    "v.1234567890",
    "(1234567890)",
    "order-11234567890",
    "order-1234567890 -9876543210",
]


class TestDomesticExtension:
    @pytest.mark.parametrize(
        ("text", "matched"), _DOMESTIC_CASES, ids=[c[1] for c in _DOMESTIC_CASES]
    )
    def test_the_quoted_oracle_leaves_the_shape(self, text: str, matched: str) -> None:
        assert reference_scrub_pii(text, None, salt="") == text

    @pytest.mark.parametrize(
        ("text", "matched"), _DOMESTIC_CASES, ids=[c[1] for c in _DOMESTIC_CASES]
    )
    def test_tors_scrubs_exactly_the_span(self, text: str, matched: str) -> None:
        # The token is the digest alone: a domestic match's head digits
        # are the area code, so the token keeps no prefix (the oracle's
        # `_scrub_phone_token` rule: the prefix only on a `+`-led
        # match).
        token = f"~{hashlib.sha256(matched.encode('utf-8')).hexdigest()[:12]}"
        assert text.count(matched) == 1
        assert tors.scrub_pii(text, salt="") == text.replace(matched, token, 1)

    @pytest.mark.parametrize(
        "text",
        _DOMESTIC_NON_MATCHES,
        ids=[f"shared-nonmatch-{i}" for i in range(len(_DOMESTIC_NON_MATCHES))],
    )
    def test_the_discipline_cuts_are_shared_non_matches(self, text: str) -> None:
        assert reference_scrub_pii(text, None, salt="") == text
        assert tors.scrub_pii(text, salt="") == text

    def test_the_guard_agrees_with_the_scanner(self) -> None:
        # The shared-miss killer (the api-keys lane's pin, applied here):
        # the guard routes rows into this lane and out of the quoted-parity
        # lanes, so an over-reporting guard would silently thin the
        # differential (a `pytest.skip` instead of an assertion) while every
        # remaining lane stayed green. Pin the guard's verdict against the
        # scanner's own outcome for every extension case and every grammar
        # cut, so neither side can drift alone.
        for text, _matched in _DOMESTIC_CASES:
            assert has_domestic_shape(text), text
            assert tors.scrub_pii(text, ["contact_phone"], salt="") != text, text
        for text in _DOMESTIC_NON_MATCHES:
            assert not has_domestic_shape(text), text
            assert tors.scrub_pii(text, ["contact_phone"], salt="") == text, text

    def test_guard_nd_follows_tors_across_scripts(self) -> None:
        """The guard's digit predicate is tors-observed, not the
        interpreter's `unicodedata` (the crate's own `Nd` table pins
        Unicode 16.0.0, distinct from `unicode-normalization`'s UCD 17.0.0
        normalization tables, while older interpreters run older UCDs) —
        spot-pinned per script, with the non-Nd numerics and the surrogate
        boundary."""
        for ch in ["0", "9", chr(0x0661), chr(0xFF19), chr(0x0968), chr(0x1D7CE), chr(0x1FBF7)]:
            assert _is_nd(ch), f"U+{ord(ch):04X}"
        for ch in ["a", "~", "+", " ", chr(0x00B2), chr(0x2169), chr(0xFF0B)]:
            assert not _is_nd(ch), f"U+{ord(ch):04X}"
        assert not _is_nd("\ud800")

    @pytest.mark.parametrize(
        ("text", "matched"),
        [
            ("415-555-2671 415-555-2672", ("415-555-2671", "415-555-2672")),
            ("(415) 555-2671 (415) 555-2672", ("(415) 555-2671", "(415) 555-2672")),
            (
                "call 415-555-2671 415-555-2672 now",
                ("415-555-2671", "415-555-2672"),
            ),
        ],
        ids=["dash-spelled-pair", "paren-spelled-pair", "prose-bridged-pair"],
    )
    def test_space_bridged_pairs_scrub_per_group(self, text: str, matched: tuple) -> None:
        # The width cut's group re-scan (the leak fix): a maximal run
        # wider than the NANP shapes spent WHOLE leaked every number it
        # bridged. Each group tokens with its own span's digest; the
        # quoted oracle (no domestic rule) still leaves the shape, and
        # the router now flags it into this lane.
        assert has_domestic_shape(text)
        assert reference_scrub_pii(text, None, salt="") == text
        expected = text
        for m in matched:
            token = f"~{hashlib.sha256(m.encode('utf-8')).hexdigest()[:12]}"
            expected = expected.replace(m, token, 1)
        assert tors.scrub_pii(text, salt="") == expected

    def test_the_group_recut_guards_are_shared_non_matches(self) -> None:
        # The re-scan's false-positive guards: a 4-digit credit-card
        # group's count passes through ten only INSIDE a digit run (a
        # cut never fires mid-spelling), a bare 10-digit group has no
        # separator to offer, and the bare id next to a real number
        # stays out while the number scrubs.
        for text in ["4111 1111 1111 1111"]:
            assert reference_scrub_pii(text, None, salt="") == text
            assert tors.scrub_pii(text, salt="") == text
            assert not has_domestic_shape(text)
        text = "9876543210 415-555-2671"
        assert has_domestic_shape(text)
        assert reference_scrub_pii(text, None, salt="") == text
        token = f"~{hashlib.sha256(b'415-555-2671').hexdigest()[:12]}"
        assert tors.scrub_pii(text, salt="") == f"9876543210 {token}"
        # A bare id bridged to a real number: the id group's probe starts
        # after its first digit, so the absorbed leading separator cannot
        # make it a match; only the real number scrubs.
        text = "order-1234567890 555-123-4567"
        assert has_domestic_shape(text)
        assert reference_scrub_pii(text, None, salt="") == text
        token = f"~{hashlib.sha256(b'555-123-4567').hexdigest()[:12]}"
        assert tors.scrub_pii(text, salt="") == f"order-1234567890 {token}"

    @pytest.mark.parametrize(
        ("text", "matched"),
        [
            ("(1234567889) 0 555-123-4567", ("(1234567889) 0", "555-123-4567")),
            ("1234567889 0 555-123-4567", ("1234567889 0", "555-123-4567")),
            ("(1234567889) 0 1", ("(1234567889) 0",)),
            ("1234567889 0 1", ("1234567889 0",)),
            ("1999-01-15 12 0 555-123-4567", ("1999-01-15 12 0", "555-123-4567")),
            ("127.0.0.1 8080 0 555-123-4567", ("127.0.0.1 8080 0", "555-123-4567")),
            ("192.168.100.1 - 0 555-123-4567", ("192.168.100.1 - 0", "555-123-4567")),
        ],
        ids=[
            "parens-bridged-one",
            "bare-bridged-one",
            "parens-rescued-only",
            "bare-rescued-only",
            "iso-date-hour-bridged-one",
            "ipv4-port-bridged-one",
            "ipv4-bridged-one",
        ],
    )
    def test_a_rejected_leading_one_group_grows_past_its_bridge(
        self, text: str, matched: tuple
    ) -> None:
        # The group re-scan's leading-`1` rule: a rejected 10-digit group
        # bridged to one more digit must stay UNSPENT so the 11th digit
        # can complete the 11-digit NANP shape — spending the rejection
        # leaves a residue pass 2 re-anchors as a fresh match (breaking
        # the idempotence contract). Each candidate scrubs WHOLE on pass
        # 1 and the output is a fixed point.
        assert has_domestic_shape(text)
        assert reference_scrub_pii(text, None, salt="") == text
        expected = text
        for m in matched:
            token = f"~{hashlib.sha256(m.encode('utf-8')).hexdigest()[:12]}"
            expected = expected.replace(m, token, 1)
        assert tors.scrub_pii(text, salt="") == expected, text
        once = tors.scrub_pii(text, ["contact_phone"], salt="")
        assert tors.scrub_pii(once, ["contact_phone"], salt="") == once, text

    @pytest.mark.parametrize(
        "text",
        ["1999-01-15 12 4567-8901", "127.0.0.1 8080 456-789"],
        ids=["iso-date-hour-multi-digit-bridge", "ipv4-port-multi-digit-bridge"],
    )
    def test_a_rejected_leading_one_group_overshoot_preserves_the_prefix(
        self, text: str
    ) -> None:
        # The growth past a rejected leading-`1` group must not corrupt
        # the non-phone prefix it grew from: an overshoot at the 12th
        # digit re-anchors past the rejected group (the bridge space),
        # never into it, and the count then never completes.
        assert not has_domestic_shape(text)
        assert reference_scrub_pii(text, None, salt="") == text
        assert tors.scrub_pii(text, salt="") == text

    def test_an_ip_port_pair_bridged_to_one_digit_stays_a_non_phone(self) -> None:
        # The leading-`1` growth's upper boundary: at eleven digits the
        # group is STILL ipv4+port (`192.168.100.1 0`), so it is spent
        # rejected and the pair survives; only the following phone cuts.
        text = "192.168.100.1 0 415-555-2671"
        assert has_domestic_shape(text)
        assert reference_scrub_pii(text, None, salt="") == text
        token = f"~{hashlib.sha256(b'415-555-2671').hexdigest()[:12]}"
        assert tors.scrub_pii(text, salt="") == f"192.168.100.1 0 {token}"
        once = tors.scrub_pii(text, ["contact_phone"], salt="")
        assert tors.scrub_pii(once, ["contact_phone"], salt="") == once

    def test_a_dirty_start_leading_one_group_spends_the_rejection(self) -> None:
        # A dirty-start leading-`1` 10-digit group cannot grow into the
        # 11-digit shape (the clean start cannot change by growing), so
        # the rejection is spent and the bridged group still scrubs whole.
        # Without the clean-start guard the dirty group would stay unspent,
        # grow to eleven rejected digits, and leak `15-555-2671`.
        text = "a1234567890 4 15-555-2671"
        assert has_domestic_shape(text)
        assert reference_scrub_pii(text, None, salt="") == text
        token = f"~{hashlib.sha256(b'4 15-555-2671').hexdigest()[:12]}"
        assert tors.scrub_pii(text, salt="") == f"a1234567890 {token}"
        once = tors.scrub_pii(text, ["contact_phone"], salt="")
        assert tors.scrub_pii(once, ["contact_phone"], salt="") == once

    @pytest.mark.parametrize(
        "text",
        [
            "job255128-4096",
            "value~255-123-4567",
            "ref c415-555-2671",
            "ref a415-555-2671",
            "ref f415-555-2671",
            "x~e292cb255128 4096",
        ],
        ids=[
            "hex-glued-job",
            "tilde-glued-value",
            "hex-c-glued",
            "hex-a-glued",
            "hex-f-glued",
            "digest-tail-composition",
        ],
    )
    def test_hex_or_tilde_glued_runs_are_shared_non_matches(self, text: str) -> None:
        # The clean-boundary rule (H2): a domestic match's first char may
        # not be glued to neither `~` nor a lowercase a-f. Both engines leave these
        # untouched, and the guard must NOT route them to the extension
        # lane (it mirrors clean, so parity is asserted here, not skipped).
        assert not has_domestic_shape(text)
        assert reference_scrub_pii(text, None, salt="") == text
        assert tors.scrub_pii(text, salt="") == text

    @pytest.mark.parametrize(
        ("text", "matched"),
        [
            ("jobg415-555-2671", "415-555-2671"),
            ("jobz415-555-2671", "415-555-2671"),
            ("jobG415-555-2671", "415-555-2671"),
            ("jobA415-555-2671", "415-555-2671"),
            ("jobF415-555-2671", "415-555-2671"),
        ],
        ids=["g-clean", "z-clean", "G-clean", "A-clean", "F-clean"],
    )
    def test_non_hex_letters_are_clean_boundaries(self, text: str, matched: str) -> None:
        # H3: clean means exactly `~` + lowercase a-f are dirty. g/z and
        # uppercase A-F are clean, so the domestic shape still fires.
        assert has_domestic_shape(text)
        # Digest alone: a domestic token keeps no prefix (the head
        # digits are the area code).
        token = f"~{hashlib.sha256(matched.encode('utf-8')).hexdigest()[:12]}"
        assert tors.scrub_pii(text, salt="") == text.replace(matched, token, 1)


_ARABIC_ONE = chr(0x0661)


def _unsalted_token(prefix: str, matched: str) -> str:
    return f"{prefix}~{hashlib.sha256(matched.encode('utf-8')).hexdigest()[:12]}"


class TestEmailTokenAdjacentNumbers:
    """The email pass emits `@domain~<12hex>`, and the digest tail
    must not swallow an adjacent domestic number (silent
    under-redaction). The token is a breaker — the number after it
    scrubs exactly — pinned in both directions (the oracle, having no
    domestic grammar, scrubs the email but leaves the number)."""

    _CASES: list[tuple[str, str, str]] = [
        # (input, the email address, the span tors scrubs)
        (
            "candidate ada+tag@azx.io 415-555-2671 no answer",
            "ada+tag@azx.io",
            "415-555-2671",
        ),
        (
            "fungai.chetima@example.com-415-555-2671",
            "fungai.chetima@example.com",
            "-415-555-2671",
        ),
    ]

    @pytest.mark.parametrize(
        ("text", "email", "matched"), _CASES, ids=["space-separated", "dash-glued"]
    )
    def test_the_quoted_oracle_leaves_the_number(self, text: str, email: str, matched: str) -> None:
        out = reference_scrub_pii(text, None, salt="")
        assert email not in out  # the email still scrubs
        assert matched in out  # but the number survives the oracle whole

    @pytest.mark.parametrize(
        ("text", "email", "matched"), _CASES, ids=["space-separated", "dash-glued"]
    )
    def test_tors_scrubs_the_number_exactly(self, text: str, email: str, matched: str) -> None:
        domain = email.split("@")[1]
        email_token = _unsalted_token(f"@{domain}", email)
        phone_token = _unsalted_token("", matched)
        assert tors.scrub_pii(text, salt="") == text.replace(email, email_token).replace(
            matched, phone_token
        )
        twice = tors.scrub_pii(tors.scrub_pii(text, salt=""), salt="")
        assert tors.scrub_pii(twice, salt="") == twice

    def test_unicode_nd_digits_after_a_token_scrub_exactly(self) -> None:
        # The non-ASCII spelling of the same corner: an email token whose
        # digest ends hex-dirty, glued to a dot-led ten-digit Nd run
        # (mathematical bold digits + one Arabic-Indic one). The match
        # needs a separator BETWEEN digits, so the positive case carries
        # an internal dot; the bare dot-led spelling is an id and both
        # engines leave it alone.
        digits = "".join(chr(0x1D7D8 + i % 3) for i in range(9)) + _ARABIC_ONE
        separated = f"{digits[:5]}.{digits[5:]}"
        email_token = _unsalted_token("@b.co", "a@b.co")
        text = f"a@b.co.{separated}"
        matched = f".{separated}"
        out = reference_scrub_pii(text, None, salt="")
        assert "a@b.co" not in out
        assert matched in out
        assert tors.scrub_pii(text, salt="") == email_token + _unsalted_token("", matched)

        bare = f"a@b.co.{digits}"
        assert reference_scrub_pii(bare, None, salt="") == email_token + f".{digits}"
        assert tors.scrub_pii(bare, salt="") == email_token + f".{digits}"


class TestBothLaneTrimmedRuns:
    """The email local removal trims a too-long digit run into exactly
    10 (or 11-with-1) — the matcher runs on the EMAIL-PASS OUTPUT, so
    the BOTH lanes route there. POSTURE CHANGE (the domestic group
    re-scan): the INPUT guard now fires on these directly — the trimmed
    shape is itself a qualifying GROUP of the wider run (its digit count
    completes at the space before the eaten tail), so
    `has_domestic_shape` no longer misses what the email pass would
    trim into a phone. The both-lane router keeps its output-side guard
    (the conservative posture: input-flagged OR output-flagged routes).
    Pinned in both directions."""

    _CASES = ["1415 555 2671 12345a@b.co", "415 555 2671 123456a@b.co"]

    @pytest.mark.parametrize("text", _CASES)
    def test_the_input_guard_hits_and_the_output_guard_backs_it_up(self, text: str) -> None:
        assert has_domestic_shape(text)
        assert _both_lane_has_domestic_shape(text, "")
        assert _both_lane_has_domestic_shape(text, None)

    @pytest.mark.parametrize("text", _CASES)
    def test_the_oracle_leaves_the_trimmed_shape_tors_scrubs_it(self, text: str) -> None:
        trimmed = text.split(" 123")[0]
        oracle = reference_scrub_pii(text, None, salt="")
        assert trimmed in oracle  # the oracle has no domestic grammar
        got = tors.scrub_pii(text, salt="")
        assert trimmed not in got  # tors scrubs the trimmed phone shape


class TestZeroLedShapes:
    """Ten-digit runs carry no leading-digit check — a `0`-led
    ten-digit shape scrubs like any other; only the eleven-digit
    non-`1`-led spelling is excluded. Pinned in both directions."""

    def test_ten_digit_zero_led_scrubs(self) -> None:
        matched = "020-794-6095"
        assert reference_scrub_pii(matched, None, salt="") == matched
        assert tors.scrub_pii(matched, salt="") == _unsalted_token("", matched)

    def test_eleven_digit_zero_led_is_a_shared_non_match(self) -> None:
        text = "0-415-555-2671"
        assert reference_scrub_pii(text, None, salt="") == text
        assert tors.scrub_pii(text, salt="") == text


# Domestic-seeded convergence: compositions built from the extension
# lane's own cases (plus separators and re-fire glue), so hypothesis
# covers the domestic matcher structurally, not just via the generic
# alphabet above.
_DOMESTIC_SEEDS = [c[0] for c in _DOMESTIC_CASES] + [
    "415-555-2671, 415-555-2672",
    "(415) 555-2671 415-555-2672 +14155552673",
    "job255128-4096",
    "value~255-123-4567",
    "~",
    " ",
    ", ",
    # H3: the disputable lanes — plus-led (international territory, never
    # a domestic fallback), an email piece (the email pass eats `+`-led
    # locals first), a non-ASCII Nd domestic spelling (Arabic-Indic ten),
    # width-negative lanes (twelve- and nine-digit runs are ids, not
    # phones), and a leading-space spelling (word separation, skipped).
    "+14155552671",
    "+ (415) 555-2671",
    "user+14155552671@example.com",
    "call 415-555-2671 ok",  # leading-space-adjacent word separation
    " 415-555-2671",
    "\u0664\u0661\u0665 \u0665\u0665\u0665 \u0662\u0666\u0667\u0661",
    "415-555-267123",
    "415-555-267",
    "-1234567890",
    # The canonical-UUID breaker: an intact UUID alone, phones
    # space-separated either side (the UUID's all-digit tail must not
    # swallow the phone after it), a phone DASH-chained to a UUID (the
    # non-space rejection shape), and non-ASCII boundary neighbours
    # (the multi-byte `é` and phone-class `١` still bound the UUID).
    "96964210-92db-4a47-b4e4-861204680757",
    "\u00e996964210-92db-4a47-b4e4-861204680757",
    "\u066196964210-9bdb-4a47-b4e4-861204680757",
    "415-555-2671 96964210-92db-4a47-b4e4-861204680757",
    "96964210-92db-4a47-b4e4-abcdef012345 415 555-2671",
    "415-555-2671-96964210-92db-4a47-b4e4-861204680757",
]
_domestic_composed = st.lists(
    st.sampled_from(_DOMESTIC_SEEDS), min_size=0, max_size=12
).map("".join)


class TestDomesticSeededConvergence:
    @given(text=_domestic_composed)
    @settings(max_examples=200, deadline=None)
    def test_domestic_compositions_converge(self, text: str) -> None:
        twice = tors.scrub_pii(tors.scrub_pii(text, salt=""), salt="")
        assert tors.scrub_pii(twice, salt="") == twice

    @given(text=_domestic_composed)
    @settings(max_examples=150, deadline=None)
    def test_domestic_phone_only_is_idempotent(self, text: str) -> None:
        once = tors.scrub_pii(text, ["contact_phone"], salt="")
        assert tors.scrub_pii(once, ["contact_phone"], salt="") == once

    @given(text=_domestic_composed)
    @settings(max_examples=150, deadline=None)
    def test_the_guard_never_over_reports_a_shape_the_scanner_leaves(
        self, text: str
    ) -> None:
        # The guard routes parity rows out of the differential lanes, so an
        # over-reporting guard thins them silently while every remaining
        # assertion stays green. The implication is deliberately one-way: a
        # `+`-led international phone is scanner-only (`+12345678` has no
        # domestic shape but the phone pass still fires), so equality would
        # be wrong in the other direction.
        if has_domestic_shape(text):
            assert tors.scrub_pii(text, ["contact_phone"], salt="") != text, text


# --- Oracle freshness: the transcription pin, not a live contract ------------
#
# The CI oracle is a TRANSCRIPTION (tests/reference.py), and the live lane
# never runs in CI — so the transcription itself must carry its provenance
# (source revision/hash + transcription date + UCD) and CI must fail when
# it goes stale (N-day freshness) or when the interpreter's UCD moves past
# the pinned tables.


# --- The opt-in live re-sync lane ---------------------------------------------------
#
class TestOracleUcd:
    """The CI oracle is a transcription, and the interpreter's UCD must
    still equal the UCD the Rust Nd tables pin: a Unicode/dependency bump
    that could move the `re` digit class invalidates the parity lanes'
    shared premise. The pin is strict only where it can fire:
    interpreters at or past the pinned UCD must match it exactly, while
    older legs skip explicitly. The behavioral lanes still run on those
    older legs; the Nd-exhaustive sweep is scoped to interpreters at or
    below the pin, where its one-directional premise holds."""

    def test_interpreter_ucd_matches_pinned_tables(self) -> None:
        import reference

        pinned = reference.SCRUB_PII_ORACLE_UCD
        running = unicodedata.unidata_version
        running_t = tuple(int(p) for p in running.split("."))
        pinned_t = tuple(int(p) for p in pinned.split("."))
        if running_t < pinned_t:
            pytest.skip(
                f"interpreter UCD {running} < pinned {pinned}: older leg "
                "predates the tables by construction; the behavioral lanes "
                "still exercise their shared older-UCD subset on this leg"
            )
        assert running == pinned, (
            f"interpreter UCD {running} != pinned "
            f"{pinned}: re-sync the scrub_pii oracle "
            "(the Nd table the `re` digit class matches on may have moved)"
        )


class TestDomesticSeedCoverage:
    """H3: the domestic seeds must span the disputable lanes — plus-led,
    @-bearing, non-ASCII Nd, width-negative, and leading-space — so the
    seeded convergence lanes cannot pass while blind to them (the
    canonical-UUID lane included)."""

    def test_seeds_cover_the_disputable_lanes(self) -> None:
        assert any("+" in s for s in _DOMESTIC_SEEDS), "no plus-led seed"
        assert any("@" in s for s in _DOMESTIC_SEEDS), "no email/@ seed"
        assert any(
            any(unicodedata.category(c) == "Nd" and not c.isascii() for c in s)
            for s in _DOMESTIC_SEEDS
        ), "no non-ASCII Nd seed"
        assert any(
            sum(unicodedata.category(c) == "Nd" for c in s) == 12 for s in _DOMESTIC_SEEDS
        ), "no 12-digit width-negative seed"
        assert any(s.startswith(" ") or s.startswith("  ") for s in _DOMESTIC_SEEDS), (
            "no leading-space seed"
        )
        assert "96964210-92db-4a47-b4e4-861204680757" in _DOMESTIC_SEEDS, (
            "no canonical-UUID seed"
        )
        assert any(
            s.startswith(("-", ".", "(", ")"))
            and s[1:].isascii()
            and s[1:].isdigit()
            and len(s) == 11
            for s in _DOMESTIC_SEEDS
        ), "no leading-separator bare-id seed"


# --- The api-keys extension lane: the keys rule past the source -----------------
#
# The source's contract is two contact rules; tors's api_keys rule is the
# credential extension, pinned the way the domestic matcher is: the
# quoted oracle leaves every key shape whole (it has no key grammar), and
# tors scrubs exactly the span — both directions named, so a regression
# on either side fails as itself instead of surfacing as a parity
# mystery. The key material here is independently spelled from
# tests/test_scrub_pii.py's zoo (a rot-13 offset into the same 62-char
# alphabet: different bytes, the same charset class — and the AWS/Azure
# tails a rot-13 offset into their own alphabets, the same posture), the
# file's independent-transcription posture. The five newer families (the
# AWS pair, xai-, ya29., the PEM span, the Azure marker) ride the same
# table, and `TestApiKeyFamilyRouting` below pins the `families=` mask
# over the closed set (selected redacts, unselected preserves whole).

_KEYS_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def _key_tail(n: int) -> str:
    return "".join(_KEYS_ALPHABET[(i + 13) % 62] for i in range(n))


# The AWS access-key tail: uppercase letters and digits only ([0-9A-Z] —
# the access-key ID alphabet, no lowercase anywhere in it), rot-13-offset
# into its own 36-char alphabet (different bytes from the battery's
# offset-zero spelling, same class).
_KEY_AWS_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def _key_aws_tail(n: int) -> str:
    return "".join(_KEY_AWS_ALPHABET[(i + 13) % 36] for i in range(n))


# The Azure storage-key tail: the connection-string secret alphabet
# ([A-Za-z0-9+/=] — base64 plus the padding/trailing `=`), the same
# rot-13-offset posture into its 65-char alphabet.
_KEY_AZURE_ALPHABET = (
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="
)


def _key_azure_tail(n: int) -> str:
    return "".join(_KEY_AZURE_ALPHABET[(i + 13) % 65] for i in range(n))


# The Airtable secret's hex alphabet ([0-9A-Fa-f]), the same offset
# posture into its own 22-char alphabet.
_KEY_HEX_ALPHABET = "0123456789abcdefABCDEF"


def _key_hex_tail(n: int) -> str:
    return "".join(_KEY_HEX_ALPHABET[(i + 13) % 22] for i in range(n))


# PEM material: a multi-line SPAN family, raised by its own block builder
# (body lines independently spelled from the battery's, same base64-line
# shape). The body is base64 lines (no separators, no `@`), so an
# unterminated block stays identity under the contact passes too — the
# near-miss pins below demand it.
_PEM_BODY = (
    "MIIBoQIBAAJBAKzv",
    "tCx2DeFgHiJkLmNoP",
    "qRsTuVwXyZ012345",
)


def _pem_block(words: str, body: tuple[str, ...] = _PEM_BODY) -> str:
    lines = [f"-----BEGIN {words} PRIVATE KEY-----", *body, f"-----END {words} PRIVATE KEY-----"]
    return "\n".join(lines)


_PEM_EC = _pem_block("EC")

# The tail builder per tail class: the one branch a family with a new
# alphabet extends, next to the guard's table.
_KEY_TAIL_BUILDERS = {
    "std": _key_tail,
    "aws": _key_aws_tail,
    "azure": _key_azure_tail,
    # The plain alphanumeric vendor tail (`_KEY_TAIL_ALNUM`): the std
    # alphabet is the same class.
    "alnum": _key_tail,
    # `whsec_`'s non-strict base64 tail: base64 is a subset of its class.
    "whsec": _key_azure_tail,
}


def _key_case(shape: str, prefix: str, n: int, kind: str) -> tuple[str, str, str]:
    key = shape + _KEY_TAIL_BUILDERS[kind](n)
    return (key, key, prefix)


_KEYS_JWT = (
    "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)

# (the key's literal shape, the token's family prefix, the tail length, the
# tail class): every prefix family at its own floor or a realistic
# multiple — the AWS pair at their 16 floor (uppercase-only tails), xai-
# and ya29. at their 20 floor, the Azure marker at its 40 floor — so the
# minimums pin exactly, not loosely.
_KEYS_TABLE: tuple[tuple[str, str, int, str], ...] = (
    ("sk-", "sk-", 48, "std"),
    ("sk-proj-", "sk-proj-", 48, "std"),
    ("sk-svcacct-", "sk-svcacct-", 48, "std"),
    ("sk-ant-api03-", "sk-ant-", 95, "std"),
    ("AIza", "AIza", 35, "std"),
    ("fw-", "fw-", 48, "std"),
    ("fw_", "fw_", 48, "std"),
    ("ak-", "ak-", 48, "std"),
    ("wk-", "wk-", 48, "std"),
    ("ghp_", "ghp_", 36, "std"),
    ("github_pat_", "github_pat_", 22, "std"),
    ("azxdev_", "azxdev_", 20, "std"),
    ("wd-", "wd-", 43, "std"),
    ("w-", "w-", 43, "std"),
    ("w-", "w-", 32, "std"),
    ("wa-", "wa-", 32, "std"),
    ("cn-", "cn-", 20, "std"),
    ("AKIA", "AKIA", 16, "aws"),
    ("ASIA", "ASIA", 16, "aws"),
    ("A3T", "A3T", 17, "aws"),
    ("AROA", "AROA", 16, "aws"),
    ("glwt-", "glwt-", 20, "std"),
    ("glffct-", "glffct-", 20, "std"),
    ("_gitlab_session=", "_gitlab_session=", 44, "azure"),
    ("xai-", "xai-", 20, "std"),
    ("ya29.", "ya29.", 20, "std"),
    ("AccountKey=", "AccountKey=", 40, "azure"),
    # The major-service vendor grammars: one row per tail shape.
    ("gsk_", "gsk_", 20, "alnum"),
    ("hf_", "hf_", 20, "alnum"),
    ("npm_", "npm_", 36, "alnum"),
    ("pypi-AgE", "pypi-AgE", 50, "std"),
    ("whsec_", "whsec_", 24, "whsec"),
    ("whsk_", "whsk_", 24, "azure"),
    ("sk_live_", "sk_live_", 24, "alnum"),
    ("rk_test_", "rk_test_", 24, "alnum"),
)

# (input, the span tors scrubs, the token's family prefix): every family
# at its own shape, the JWT, the PEM span block, the keys-before-phone
# order (the dash-separated ten-digit run inside the tail — the phone
# pass must see only the token), and a key embedded in error prose.
_KEYS_CASES: list[tuple[str, str, str]] = [
    _key_case(shape, prefix, n, kind) for shape, prefix, n, kind in _KEYS_TABLE
] + [
    (_KEYS_JWT, _KEYS_JWT, "Bearer"),
    # The two segmented grammars and the Airtable split: an exact-width
    # first run, one delimiter, then the secret run.
    (
        "cn-" + _key_tail(12) + "." + _key_tail(43),
        "cn-" + _key_tail(12) + "." + _key_tail(43),
        "cn-",
    ),
    (
        "SG." + _key_tail(22) + "." + _key_tail(43),
        "SG." + _key_tail(22) + "." + _key_tail(43),
        "SG.",
    ),
    (
        "pat" + _key_tail(14) + "." + _key_hex_tail(64),
        "pat" + _key_tail(14) + "." + _key_hex_tail(64),
        "pat",
    ),
    # The Slack section grammar.
    (
        "xoxb" + "-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUv",
        "xoxb" + "-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUv",
        "xoxb",
    ),
    # RFC 7468 section 4's PKCS#8 label: zero algorithm words.
    (
        "-----BEGIN PRIVATE KEY-----\n" + "\n".join(_PEM_BODY) + "\n-----END PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----\n" + "\n".join(_PEM_BODY) + "\n-----END PRIVATE KEY-----",
        "PEM",
    ),
    (
        f"leaked sk-proj-415-555-2671{_key_tail(20)} in an error",
        f"sk-proj-415-555-2671{_key_tail(20)}",
        "sk-proj-",
    ),
    (_PEM_EC, _PEM_EC, "PEM"),
    # The shared close: a word-glued block head is armor (the close's
    # dashes double as the head's), the block redacts whole, the glue
    # word stays verbatim — so the span is still exactly the block.
    ("abc" + _PEM_EC, _PEM_EC, "PEM"),
    # Escape-spelled keys (the boundary rule's escape arms): keys behind
    # a complete escape route through the guard's escape grammar — the
    # span is still exactly the key, the escape spelling verbatim.
    (
        "err:%3D" + f"sk-proj-{_key_tail(48)}",
        f"sk-proj-{_key_tail(48)}",
        "sk-proj-",
    ),
    (
        "err:\\u0027" + f"sk-proj-{_key_tail(48)}",
        f"sk-proj-{_key_tail(48)}",
        "sk-proj-",
    ),
    (
        "err:\\x1f" + f"gho_{_key_tail(36)}",
        f"gho_{_key_tail(36)}",
        "gho_",
    ),
    (
        "err:\\n" + f"glpat-{_key_tail(20)}",
        f"glpat-{_key_tail(20)}",
        "glpat-",
    ),
    # The ANSI CSI arm and the \UHHHHHHHH arm: the raw-ESC spelling of
    # colored terminal output, and Python's ascii()/backslashreplace
    # non-BMP spelling — the head after either fires.
    (
        "err:\x1b[31m" + f"sk-proj-{_key_tail(48)}",
        f"sk-proj-{_key_tail(48)}",
        "sk-proj-",
    ),
    (
        "err:\\U0001F600" + f"gho_{_key_tail(36)}",
        f"gho_{_key_tail(36)}",
        "gho_",
    ),
    # Hyphen-preceded unambiguous vendor prefixes scrub (span starts after `-`).
    (
        "build-hf_" + _key_tail(20),
        "hf_" + _key_tail(20),
        "hf_",
    ),
    (
        "-AKIA" + _key_aws_tail(16),
        "AKIA" + _key_aws_tail(16),
        "AKIA",
    ),
    (
        "-sk-proj-" + _key_tail(20),
        "sk-proj-" + _key_tail(20),
        "sk-proj-",
    ),
    (
        "-sk-ant-" + _key_tail(20),
        "sk-ant-" + _key_tail(20),
        "sk-ant-",
    ),
]

_KEYS_NON_MATCHES: list[str] = [
    # The grammar cuts, shared by BOTH engines: one-under tails at every
    # distinct minimum, the uppercase spelling, the bare prefix, the
    # mid-token prefix, and the unmarked/degenerate JWT spellings — plus
    # the five newer families' own cuts: one-under AWS/xai/gcp/Azure
    # tails, the lowercase (or uppercase, where the family is lowercase)
    # spellings, the mid-token markers, and the unterminated, mismatched,
    # empty-words, lowercase, and glued PEM blocks.
    "sk-" + _key_tail(19),
    "sk-",
    "SKI-" + _key_tail(48),
    "AIza" + _key_tail(34),
    "ghp_" + _key_tail(35),
    "github_pat_" + _key_tail(21),
    "azxdev_" + _key_tail(19),
    "wd-" + _key_tail(42),
    "w-" + _key_tail(31),
    "wa-" + _key_tail(31),
    # The urlsafe guard's negatives: the same 32..=42 band and every `wa-`
    # width stay identity for kebab slugs, Title-Case headings, CamelCase
    # identifiers, ISO timestamps, mixed-case UUIDs, hex digests, and a
    # left-hyphenated head.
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
    "foo-wa-AbCdEf0123456789_GhIjKlMnOpQrStUv",
    "cn-" + _key_tail(19),
    "fw-" + _key_tail(19),
    "ak-" + _key_tail(19),
    "xak-" + _key_tail(48),
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKx",
    "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.c2ln",
    "Bearer eyJ.a.b.c",
    "AKIA" + _key_aws_tail(15),
    "akia" + _key_aws_tail(16),
    "ASIA" + _key_aws_tail(15),
    "A3T" + _key_aws_tail(16),
    "AROA" + _key_aws_tail(15),
    "aroa" + _key_aws_tail(16),
    "glwt-" + _key_tail(19),
    "glffct-" + _key_tail(19),
    # The Google refresh-token spelling: documented exclusion (the one
    # family head that would end in an Nd digit — a phone number and a
    # refresh token in one space-bridged run would compose a phone match
    # through the token's own head; see the impl table doc).
    "1//" + _key_tail(20),
    "x1//" + _key_tail(20),
    "_gitlab_session=" + _key_azure_tail(39),
    "_GITLAB_SESSION=" + _key_azure_tail(44),
    "x" + "AKIA" + _key_aws_tail(16),
    "xai-" + _key_tail(19),
    "XAI-" + _key_tail(20),
    "ya29." + _key_tail(19),
    "YA29." + _key_tail(20),
    "xya29." + _key_tail(20),
    "\n".join(["-----BEGIN EC PRIVATE KEY-----", *_PEM_BODY]),
    _pem_block("EC").replace(
        "-----END EC PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----"
    ),
    "-----begin ec private key-----\n" + "\n".join(_PEM_BODY) + "\n-----end ec private key-----",
    # The new vendor grammars' one-under spellings and benign prose.
    "cn-" + _key_tail(11) + "." + _key_tail(43),
    "cn-" + _key_tail(13) + "." + _key_tail(43),
    "cn-" + _key_tail(12) + "." + _key_tail(42),
    "pat" + _key_tail(13) + "." + _key_hex_tail(64),
    "pat" + _key_tail(14) + "." + _key_hex_tail(63),
    "SG." + _key_tail(21) + "." + _key_tail(43),
    "SG." + _key_tail(22) + "." + _key_tail(42),
    "whsec_" + _key_azure_tail(23),
    "whsk_" + _key_azure_tail(23),
    "hf_" + _key_tail(19),
    "gsk_" + _key_tail(19),
    "npm_" + _key_tail(35),
    "pypi-AgE" + _key_tail(49),
    "sk_live_" + _key_tail(23),
    "hf_model_checkpoint_dir",
    "gsk_api_key_value",
    "xoxb-abc",
    "AccountKey=" + _key_azure_tail(39),
    "Accountkey=" + _key_azure_tail(44),
    "xAccountKey=" + _key_azure_tail(40),
    # The escape cuts (the guard's escape grammar must reject partials
    # and self-escaped backslashes the same way the scanner does): a
    # doubled backslash escapes itself (the neighbor a literal letter,
    # the head mid-token), a percent sign without two hex digits is
    # prose, and octal munch is maximal (a fourth digit is a literal
    # continuation).
    "x\\\\x41sk-" + _key_tail(48),
    "x%3sk-" + _key_tail(48),
    "x\\1234sk-" + _key_tail(48),
    "x[31msk-" + _key_tail(48),
    # Hyphen left boundary negatives: short lowercase hyphenated heads in
    # kebab-case identifiers, hyphen-preceded Bearer JWTs, and underscore-glued
    # unambiguous prefixes all stay untouched.
    "my_AKIA" + _key_aws_tail(16),
    "env_hf_" + _key_tail(20),
    "deploy-cn-north-1-production-service-v2",
    "project-xai-explainability-pipeline",
    "region-ak-anchorage-production-cluster",
    "report-wk-2026-12-weekly-summary-final",
    "edge-fw-production-ingress-policy-v3",
    "locale-sk-slovakia-translations-bundle",
    "-Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc",
]


class TestApiKeyExtension:
    @pytest.mark.parametrize(
        ("text", "matched", "prefix"),
        _KEYS_CASES,
        ids=[f"{c[2]}-{i}" for i, c in enumerate(_KEYS_CASES)],
    )
    def test_the_quoted_oracle_leaves_the_shape(self, text: str, matched: str, prefix: str) -> None:
        # The oracle is the two-rule contact contract: no key grammar, no
        # domestic grammar — every key shape (the digit-bearing tail
        # included) survives it whole.
        assert reference_scrub_pii(text, None, salt="") == text

    @pytest.mark.parametrize(
        ("text", "matched", "prefix"),
        _KEYS_CASES,
        ids=[f"{c[2]}-{i}" for i, c in enumerate(_KEYS_CASES)],
    )
    def test_tors_scrubs_exactly_the_span(self, text: str, matched: str, prefix: str) -> None:
        # The unsalted digest, derived independently (hashlib): the family
        # prefix verbatim over the digest of the FULL matched key. The
        # phone-bearing key pins the pass order — the whole key is one
        # span, the phone pass never sees the digit run — and every
        # output converges.
        token = f"{prefix}~{hashlib.sha256(matched.encode('utf-8')).hexdigest()[:12]}"
        assert text.count(matched) == 1
        once = tors.scrub_pii(text, salt="")
        assert once == text.replace(matched, token, 1)
        twice = tors.scrub_pii(once, salt="")
        assert tors.scrub_pii(twice, salt="") == twice

    @pytest.mark.parametrize(
        "text",
        _KEYS_NON_MATCHES,
        ids=[f"key-nonmatch-{i}" for i in range(len(_KEYS_NON_MATCHES))],
    )
    def test_the_grammar_cuts_are_shared_non_matches(self, text: str) -> None:
        # Both engines leave these untouched, and the guard must NOT
        # route them to the extension lane (it mirrors the boundary rule
        # and the minimums exactly), so parity is asserted here, never
        # skipped.
        assert not has_api_key_shape(text)
        assert reference_scrub_pii(text, None, salt="") == text
        assert tors.scrub_pii(text, salt="") == text

    def test_the_guard_routes_every_key_case(self) -> None:
        # The mirror must agree with the landed scanner's routing: every
        # extension case (the embedded-in-prose and phone-bearing
        # spellings included) flags, so the parity lanes skip exactly
        # what this lane pins.
        for text, _matched, _prefix in _KEYS_CASES:
            assert has_api_key_shape(text), text

    def test_the_guard_agrees_with_the_scanner_over_cases_and_cuts(self) -> None:
        # The shared-miss killer: for every extension case and every
        # grammar cut, the guard's verdict must equal the scanner's own
        # (scrubbed vs whole) under families=None — if both miss a
        # shape, one side still disagrees with the scrub outcome here.
        for text, _matched, _prefix in _KEYS_CASES:
            assert has_api_key_shape(text), text
            assert tors.scrub_pii(text, ["api_keys"], salt="") != text, text
        for text in _KEYS_NON_MATCHES:
            assert not has_api_key_shape(text), text
            assert tors.scrub_pii(text, ["api_keys"], salt="") == text, text

    def test_the_corpus_is_key_free_so_the_parity_lanes_assert_it(self) -> None:
        # The existing quoted-pin lanes stay meaningful only while the
        # corpus (and the composed hypothesis alphabet's pieces) carry no
        # key shape: a key-bearing row would silently SKIP instead of
        # asserting parity. Pinned so a future corpus edit that adds one
        # fails loudly here instead of quietly thinning the differential.
        # (`+`, hex, and the zoo's letters cannot compose a family prefix
        # — no piece ends in a family head's lead chars — and the
        # hypothesis lanes route composed exceptions out with the guard.)
        for row in CORPUS:
            assert not has_api_key_shape(row), row
        for piece in _PIECES:
            assert not has_api_key_shape(piece), piece


# --- The family-selection routing: the `families=` mask over the closed set --
#
# `families=None` is every family this version knows; a recipe names
# its subset.
# The scanner still walks longest-prefix-first and the FIRST family whose
# grammar HOLDS wins the span: selected, it redacts; unselected, the span
# is spent whole and preserved verbatim (counted as skipped, no redaction
# inside it); a family whose grammar FAILS (a too-short tail) falls
# through to shorter prefixes as today. So with `families=[one]`, inputs
# bearing only other families are parity-assertable directly — tors and
# the oracle both leave them whole — and the selected family's own shapes
# pin in the extension lane. The routing tables below derive from the one
# case table above, so the next family joins them by joining it.
_ALL_KEY_FAMILIES: tuple[str, ...] = (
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

# Token prefix -> recipe family: the new families' markers are
# unambiguous (AKIA/ASIA, xai-, ya29., the PEM block, AccountKey=) and
# the JWT is its own recipe; the old prefixes' grouping follows the
# recipe's names as read. Only the new-family selections below are
# exercised, so an old case is "other" under every one of them no matter
# which old name it carries — a regroup of the old names cannot redden a
# routing pin, only the registry pin above names the set.
_KEY_TOKEN_FAMILY: dict[str, str] = {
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
    "github_pat_": "github",
    "azxdev_": "minted",
    "wd-": "minted",
    "w-": "minted",
    "wa-": "minted",
    "cn-": "minted",
    "Bearer": "jwt",
    "AKIA": "aws",
    "ASIA": "aws",
    "A3T": "aws",
    "AGPA": "aws",
    "AIDA": "aws",
    "AIPA": "aws",
    "ANPA": "aws",
    "ANVA": "aws",
    "AROA": "aws",
    "glwt-": "gitlab",
    "glffct-": "gitlab",
    "_gitlab_session=": "gitlab",
    "xai-": "xai",
    "ya29.": "gcp_oauth",
    "PEM": "pem",
    "AccountKey=": "azure",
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
}

# The selections this lane exercises: each new family alone (its own
# shapes pin, everything else passes through) and the all-but-jwt recipe
# (the JWT passes through).
_NEW_FAMILIES: tuple[str, ...] = (
    "aws",
    "xai",
    "gcp_oauth",
    "pem",
    "azure",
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
_ALL_BUT_JWT: list[str] = [f for f in _ALL_KEY_FAMILIES if f != "jwt"]

# (selecting family, input, span, token prefix): every case whose family
# is NOT the selection passes through whole ...
_ROUTING_UNSELECTED: list[tuple[str, str, str, str]] = [
    (family, text, matched, prefix)
    for family in _NEW_FAMILIES
    for text, matched, prefix in _KEYS_CASES
    if _KEY_TOKEN_FAMILY[prefix] != family
]
# ... and every case whose family IS the selection scrubs exactly.
_ROUTING_SELECTED: list[tuple[str, str, str, str]] = [
    (family, text, matched, prefix)
    for family in _NEW_FAMILIES
    for text, matched, prefix in _KEYS_CASES
    if _KEY_TOKEN_FAMILY[prefix] == family
]


class TestApiKeyFamilyRouting:
    def test_the_registry_lists_the_closed_set(self) -> None:
        # getattr, not a top-level import: before the core lands there is
        # no such name, and the empty default fails this equality — the
        # correct red, in one test, not at collection.
        assert set(getattr(tors, "KEY_FAMILIES", ())) == set(_ALL_KEY_FAMILIES)

    @pytest.mark.parametrize(
        ("family", "text", "matched", "prefix"),
        _ROUTING_UNSELECTED,
        ids=[f"{f}-leaves-{p}-{k}" for k, (f, _t, _m, p) in enumerate(_ROUTING_UNSELECTED)],
    )
    def test_unselected_families_leave_the_shape_whole(
        self, family: str, text: str, matched: str, prefix: str
    ) -> None:
        # With `families=[one new family]`, every other family's shape is
        # parity-assertable directly: tors spends the span whole and
        # preserves it verbatim (the keys-only lane, so the contact passes
        # cannot touch the phone-bearing key either), and the oracle — no
        # key grammar under any lane — leaves it whole. Asserted equal,
        # never skipped. (Red until the core lands: `families=` is still
        # a TypeError there.)
        assert has_api_key_shape(text)  # non-vacuous: the all-family guard flags it
        assert reference_scrub_pii(text, ["api_keys"], salt="") == text
        got = tors.scrub_pii(text, ["api_keys"], salt="", families=[family])
        assert got == text
        assert got == reference_scrub_pii(text, ["api_keys"], salt="")

    @pytest.mark.parametrize(
        ("family", "text", "matched", "prefix"),
        _ROUTING_SELECTED,
        ids=[f"{f}-scrubs-{p}" for f, _t, _m, p in _ROUTING_SELECTED],
    )
    def test_the_selected_family_scrubs_exactly_the_span(
        self, family: str, text: str, matched: str, prefix: str
    ) -> None:
        # The other side of the mask: the selecting recipe redacts exactly
        # the span — the family prefix verbatim over the digest of the
        # FULL match, PEM block newlines included. (Red until the core
        # lands, same TypeError.)
        token = _unsalted_token(prefix, matched)
        assert text.count(matched) == 1
        assert tors.scrub_pii(text, ["api_keys"], salt="", families=[family]) == text.replace(
            matched, token, 1
        )

    def test_all_but_jwt_leaves_a_jwt_whole(self) -> None:
        # The all-but-jwt recipe's routing: jwt unselected, its span spent
        # whole and preserved verbatim — parity-assertable directly, both
        # engines leaving it whole. (Red until the core lands.)
        assert has_api_key_shape(_KEYS_JWT)
        assert reference_scrub_pii(_KEYS_JWT, ["api_keys"], salt="") == _KEYS_JWT
        got = tors.scrub_pii(_KEYS_JWT, ["api_keys"], salt="", families=_ALL_BUT_JWT)
        assert got == _KEYS_JWT
        assert got == reference_scrub_pii(_KEYS_JWT, ["api_keys"], salt="")

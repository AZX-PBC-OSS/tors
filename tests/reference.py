"""The pure-Python reference pipeline (the differential oracle) and the deterministic
corpora shared by the correctness, parity, GIL-release-proof, and wall-time tests.

``reference_normalize`` reimplements tors's pipeline directly against the *running
interpreter's* ``unicodedata`` and ``re`` (the pipeline's original pure-Python
spelling, unchunked), so the oracle is fully self-contained while still pinning tors
against each interpreter's own Unicode tables. ``reference_finalize`` appends the
SHA-256 tail a normalize-then-hash dedupe gate computes. The corpus builders are
deterministic (no rng), so every gap/wall number quoted in the test docstrings is
reproducible byte-for-byte.

Division of labour, so nobody "fixes" an oracle back to interpreter calls: the
normalization oracles above ride the interpreter's own tables on purpose (that is the
parity question they answer), while the oracles built on the tokenizer
(``reference_minhash_tokens``, ``reference_char_fold``) delegate their Unicode-sensitive
case folding and NFC primitives to tors. An interpreter-side fold would
compare two different UCDs and call it an algorithmic disagreement;
``tests/test_segmentation.py`` pins the UAX #29 segmentation rules and
structural properties instead, and ``tests/test_parity.py`` pins the
normalization and case-folding tables exhaustively.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import struct
import unicodedata
from collections.abc import Callable, Sequence
from typing import NamedTuple

from hypothesis import strategies as st

from strict_auth_reference import (
    _BRACKET_CLEAN,
    _BRACKET_CLOSERS,
    _ROLE_AFTER_RESOLVED_PREFIX,
    _ROLE_INITIAL,
    Role,
    _following_quoted_key_value_start,
    _following_quoted_key_value_starts,
    _FollowingQuotedKeyScan,
    _FrameRunScanState,
    _has_odd_preceding_backslashes_since,
    _immediate_empty_quote_pair_at,
    _json_number_end,
    _json_string_content_is_valid,
    _line_container_stack_at,
    _quote_frame_at,
    _quote_frame_before,
    _QuoteFrame,
    _skip_hspace,
    _skip_json_ws,
    _skip_quote_frame,
    _skip_serialized_json_ws,
    _starts_with_wrapper_delimiter,
    _StrictFrameContext,
    _wrapper_arity,
    _wrapper_json_array_tail_end_with_stride,
    _wrapper_json_object_tail_end_with_stride,
    _wrapper_json_outer_closer_at,
    _wrapper_json_string_end_with_stride,
    _wrapper_scan_limit,
)

# Named constants built from codepoints (pure-ASCII source, never a literal typed
# accented/space character): a combining-mark sequence and its precomposed form are
# visually identical in an editor but byte-distinct, and cases built from these constants
# depend on that distinction.
_E_ACUTE_PRECOMPOSED = chr(0x00E9)
_COMBINING_ACUTE = chr(0x0301)
_NBSP = chr(0x00A0)
_LINE_SEP = chr(0x2028)
_PARA_SEP = chr(0x2029)
_IDEOGRAPHIC_SPACE = chr(0x3000)

# Cross-UCD case-fold pairs: single characters whose case mapping arrives in a
# Unicode version newer than one side of a ``rustc``/CPython pairing knows, so
# the two sides legitimately disagree about them (``tests/test_parity.py`` pins
# those tables exhaustively). Each entry is ``(case_id, upper, lower)``:
# ``upper`` lowercases to ``lower`` only on the ahead side, and both stay
# unassigned on the behind side, where the grounding tokenizer's alphanumeric
# filter drops them. Naming the pairs here keeps the codepoint literals and the
# UCD rationale in one place instead of restating them per test module.
CROSS_UCD_CASEFOLD_PAIRS: tuple[tuple[str, str, str], ...] = (
    # U+16EA0 (Beria Erfe Capital Letter Arkab) -> U+16EBB: assigned in UCD 17.0.
    ("beria-erfe-arkab", "\U00016ea0", "\U00016ebb"),
    # U+1DF40 -> U+1DF41: assigned in UCD 18.0.
    ("cased-1df40", "\U0001df40", "\U0001df41"),
)

# The minhash-family rows: one representative character per cross-UCD pair
# (derived from the pairs above, never re-typed), plus the Final_Sigma case a
# cased-property reclassification moves. U+0295 (LATIN LETTER PHARYNGEAL
# VOICED FRICATIVE, assigned since Unicode 1.1) is ``Ll`` (Cased) through UCD
# 16.0 and ``Lo`` (uncased) in UCD 17.0, so a following U+03A3 folds to U+03C2
# (final sigma) or U+03C3 (medial) depending on the table version -- invisible
# on a single character, visible on the pair.
CROSS_UCD_MINHASH_CASES: tuple[tuple[str, str], ...] = (
    *((case_id, upper) for case_id, upper, _ in CROSS_UCD_CASEFOLD_PAIRS),
    ("pharyngeal-final-sigma", "\u0295\u03a3"),
)

_BLANK_RUN = re.compile(r"\n{3,}")
_TRAILING_WS = re.compile(r"[ \t]+\n")


def reference_normalize(text: str) -> str:
    """Pure-Python reimplementation of the pipeline's original spelling, unchunked. The
    self-contained correctness oracle: it depends only on the running interpreter."""
    normalized = unicodedata.normalize("NFC", text)
    normalized = normalized.replace("\r\n", "\n").replace("\r", "\n")
    normalized = _TRAILING_WS.sub("\n", normalized)
    normalized = _BLANK_RUN.sub("\n\n", normalized)
    return normalized.strip()


def reference_finalize(text: str) -> tuple[str, str]:
    """The ``finalize`` oracle: ``(normalized, lowercase-hex sha256 of the normalized
    text's UTF-8 bytes)``, exactly ``hashlib.sha256(...).hexdigest()``, the expression a
    normalize-then-hash dedupe gate computes, and what ``tors.finalize`` must stay
    byte-identical to."""
    normalized = reference_normalize(text)
    return normalized, hashlib.sha256(normalized.encode("utf-8")).hexdigest()


@st.composite
def pathological_text(draw: st.DrawFn) -> str:
    """Strings built from whitespace-heavy, line-ending-heavy, and NFC-sensitive pieces,
    biased toward exactly the content classes that stress this pipeline, rather than
    uniform random unicode (covered separately by plain ``st.text`` in the tests that
    also use this strategy)."""
    pieces = st.one_of(
        st.just(""),
        st.text(alphabet="ab" + _E_ACUTE_PRECOMPOSED, min_size=0, max_size=10),
        st.text(alphabet="e" + _COMBINING_ACUTE, min_size=0, max_size=6),
        st.text(alphabet=" \t", min_size=1, max_size=30),
        st.text(alphabet="\n", min_size=1, max_size=10),
        st.text(alphabet="\r", min_size=1, max_size=10),
        st.sampled_from(["\r\n", "\r\n\r\n", " \n", "\t\n", " \t\n", "\n\n\n", "\r\r\r"]),
        st.sampled_from([_NBSP, _IDEOGRAPHIC_SPACE, _LINE_SEP, _PARA_SEP]),
    )
    parts = draw(st.lists(pieces, min_size=0, max_size=25))
    return "".join(parts)


# --- Deterministic corpora ---------------------------------------------------------
#
# The prose recipe is the deterministic prose-corpus idiom the original specification
# pinned: a repeated sentence + "\n\n", so every measurement in this suite is comparable
# across cells for the same shape of text. Sizes are UTF-8 bytes, unit-quantized: a
# 12 MiB target lands within one unit of 12 MiB.

_PROSE_SENTENCE = (
    "The quarterly oil sample interval for field outages was adjusted after the bushing "
    "torque specifications changed. Maintenance windows now close within fourteen days. "
)

# Same sentence with three decomposed accents (base letter + U+0301, built by
# concatenation so the source stays ASCII), the composition-heavy corpus planned for
# the consumer's loop-safety re-measure at swap-in time (spec m3).
_DECOMPOSED_SENTENCE = (
    "The quarte"
    + _COMBINING_ACUTE
    + "rly oil sa"
    + _COMBINING_ACUTE
    + "mple interval for field outa"
    + _COMBINING_ACUTE
    + "ges was adjusted after the bushing "
    "torque specifications changed. Maintenance windows now close within fourteen days. "
)

# The decomposed sentence plus a compatibility ligature (U+FB01) and a
# fullwidth digit (U+FF10) per unit, the corpus for the K-forms' full-pass
# cells. Why it exists (a finding): the plain decomposed corpus carries
# no compatibility mappings, so under NFKC/NFKD it quick-checks Yes and the
# identity-return fast path hands it back unchanged, so the D-forms' transform
# band needs input that still pays the pass.
_LIGATURE_FI = chr(0xFB01)
_FULLWIDTH_ZERO = chr(0xFF10)

_COMPAT_SENTENCE = (
    "The quarte"
    + _COMBINING_ACUTE
    + "rly oil sa"
    + _COMBINING_ACUTE
    + "mple interval "
    + _LIGATURE_FI
    + "eld outa"
    + _COMBINING_ACUTE
    + "ges was adjusted "
    + _FULLWIDTH_ZERO
    + " days after the bushing "
    "torque specifications changed. Maintenance windows now close within fourteen days. "
)

# Entity-bearing prose for tors.html_unescape's cells: the prose sentence shape
# with nine html5 entity refs per ~131 chars (~7% density, dense but the
# shape real escaped text produces). Pure ASCII on the wire (entities are);
# the decoded output is non-ASCII (e, copyright, nbsp, therefore), which is
# what makes the output-marshalling band of the GIL cells the interesting one.
_ENTITY_SENTENCE = (
    "The quarterly &amp; field &lt;outage&gt; interval &quot;adjusted&quot; after "
    "&#233; the bushing &copy; changed &nbsp; for torque &there4; specs. "
)

# Contact-bearing prose for tors.scrub_pii's cells: the error-excerpt shape the
# function exists for (an upstream rejection echoing a candidate's address and
# number), one email plus one human-spelled E.164 number per sentence, with a
# bare digit run ("ticket 4096") riding along as the deliberate non-match the
# phone rule's `+` anchoring must leave alone. ``benches/pii.rs`` builds
# the same bytes so bench numbers and Python-side wall/GIL cells cross-reference.
_CONTACTS_SENTENCE = (
    "The intake desk rang fungai.chetima@example.com at +1 (415) 555-2671 "
    "twice about ticket 4096, no answer. "
)


def _repeat_to(target_bytes: int, unit: str) -> str:
    return unit * max(1, target_bytes // len(unit.encode("utf-8")))


def prose(target_bytes: int) -> str:
    """Plain prose paragraphs ("\n\n"-separated): the corpus shape the original
    specification's audit used."""
    return _repeat_to(target_bytes, _PROSE_SENTENCE * 4 + "\n\n")


def decomposed(target_bytes: int) -> str:
    """Prose with decomposed accents: every paragraph pays the NFC composition pass."""
    return _repeat_to(target_bytes, _DECOMPOSED_SENTENCE * 4 + "\n\n")


def compat(target_bytes: int) -> str:
    """Decomposed prose with compatibility mappings (ligature, fullwidth
    digit): the corpus that still pays NFKC/NFKD's full pass now that the
    quick-check fast path identity-returns plain decomposed text."""
    return _repeat_to(target_bytes, _COMPAT_SENTENCE * 4 + "\n\n")


def crlf(target_bytes: int) -> str:
    """Prose with CRLF endings and trailing space/tab runs: the fold/drop-heavy variant."""
    return _repeat_to(target_bytes, _PROSE_SENTENCE * 4 + " \t\r\n\r\n")


def entities(target_bytes: int) -> str:
    """Prose dense with html5 entity refs (nine per sentence): the
    html_unescape corpus: ASCII in, non-ASCII decoded out."""
    return _repeat_to(target_bytes, _ENTITY_SENTENCE * 4 + "\n\n")


def contacts(target_bytes: int) -> str:
    """Prose with one email and one human-spelled E.164 number per sentence
    (plus a bare digit run per sentence the phone rule must leave alone):
    the scrub_pii corpus, the contact-dense error-excerpt shape."""
    return _repeat_to(target_bytes, _CONTACTS_SENTENCE * 4 + "\n\n")


# Exception-shaped text for tors.scrub_log_text's cells: a rendered asyncpg-style
# failure whose DETAIL line quotes a caller-supplied key value (the row-value
# leak the pg_detail_lines rule exists for; HINT kept — it is structural), a DSN
# carrying both a userinfo password and a password-family query parameter (both
# mask rules fire on it), and a repr()-flattened twin whose DETAIL run rides
# literal \n separators (the escaped segmenter's shape). Those
# DETAIL/userinfo/conninfo rules fire once per unit; the protocol and unified
# secret no-fire lanes execute too, so a scrub cell measures the canonical
# chain+splice rather than the whole-call identity fast path. Pure ASCII: the
# GIL cell's argument borrow is then the
# zero-copy class (the replace_many dense cell's shape); non-ASCII scrub shapes
# are the differential battery's job (tests/test_scrub_log_text_parity.py), not
# a corpus concern. ``benches/text.rs`` mirrors this constant (SCRUB_SENTENCE)
# so bench numbers and Python-side cell numbers cross-reference on the same bytes.
_SCRUB_SENTENCE = (
    "Traceback (most recent call last):\n"
    "  File 'worker/run.py', line 88, in run\n"
    "JobError: duplicate key value violates unique constraint 'jobs_idempotency_key'\n"
    "DETAIL:  Key (idempotency_key)=(customer-4417-a3f2) already exists.\n"
    "HINT: The SQL statement is unchanged.\n"
    "connect dsn=postgresql://worker:S3cr3t-x9@db.internal:5432/prod?password=fallback\n"
    "JobError('duplicate key\\nDETAIL:  Key (idempotency_key)=(customer-4417-a3f2) "
    "already exists.')\n"
)


def scrub_corpus(target_bytes: int) -> str:
    """Rendered-exception text (real-newline DETAIL line, DSN with both
    credential shapes, repr()-flattened DETAIL run): the scrub_log_text
    corpus, with the protocol and unified secret no-fire lanes included."""
    return _repeat_to(target_bytes, _SCRUB_SENTENCE * 4 + "\n")


# The bytes-in corpora for the bytes surface (decode_utf8 / finalize_utf8 /
# b64_encode_bytes): the named str corpora rendered to UTF-8. ``benches/bytes.rs``
# builds the same bytes in Rust.
_CORPUS_BUILDERS: dict[str, Callable[[int], str]] = {
    "prose": prose,
    "decomposed": decomposed,
    "compat": compat,
    "crlf": crlf,
    "entities": entities,
    "contacts": contacts,
    "scrub": scrub_corpus,
}


def corpus_utf8(kind: str, target_bytes: int) -> bytes:
    """The ``kind`` corpus (``prose`` / ``decomposed`` / ``compat`` / ``crlf``
    / ``entities`` / ``contacts`` / ``scrub``) as UTF-8 bytes, the
    byte-compatible counterpart of the str corpora, for the bytes-in API."""
    return _CORPUS_BUILDERS[kind](target_bytes).encode("utf-8")


def corpus_b64(kind: str, target_bytes: int) -> str:
    """The ``kind`` corpus base64-encoded (standard alphabet, padded, ASCII), the
    input corpus for ``tors.b64_decode`` cells: decoding it yields the
    ``corpus_utf8`` bytes back, so the ``target_bytes`` semantics (the decoded
    size) stay comparable with every other corpus kind."""
    return base64.b64encode(corpus_utf8(kind, target_bytes)).decode("ascii")


# --- diff-opcode pair corpora ------------------------------------------------------
#
# (a, b) string pairs for ``tors.diff_opcodes``'s wall and GIL cells, built from
# the prose recipe so every size stays comparable with the rest of the suite's
# corpora. ``benches/diff.rs`` builds the same pairs in Rust (from the shared
# ``prose`` recipe in ``benches/common/mod.rs``) so bench numbers and
# Python-side cell numbers cross-reference on the same bytes.

# The word swap applied to the "replaced" lines of the near-identical pair (and
# to its one inserted line): a small, realistic in-line edit (four word
# substitutions inside a 524-char paragraph line) rather than a wholesale
# different line.
_DIFF_WORD_SWAP = ("quarterly", "monthly")

# Edit positions as non-dyadic line fractions, spelled as (numerator,
# denominator) pairs so the integer math mirrors the Rust side exactly:
# n // 5, n // 3, (2 * n) // 3, (7 * n) // 9 for the four replaced lines,
# n // 7 for the deleted line, (4 * n) // 9 for the inserted line. Dyadic
# fractions (1/4, 1/2, 3/4 ...) collide with the Myers divide-and-conquer's
# bisection midpoints at every recursion depth and fragment the op stream:
# measured, the same six edits at n/4, n/2, 3n/4 produce 18,917 ops at 12 MiB
# where these positions produce 235. The op count is the algorithm's business;
# the corpus's job is to not manufacture pathology.
_DIFF_REPLACE_FRACTIONS = ((1, 5), (1, 3), (2, 3), (7, 9))
_DIFF_DELETE_FRACTION = (1, 7)
_DIFF_INSERT_FRACTION = (4, 9)

# The shuffled pair's deterministic u64 LCG (Knuth-style constants), inline
# arithmetic, not the ``random`` module, so the corpus is reproducible
# byte-for-byte on every machine and matches the Rust twin exactly (Python's
# big ints masked to 64 bits behave identically to u64 wrapping ops).
_DIFF_LCG_SEED = 0x9E3779B97F4A7C15
_DIFF_LCG_MUL = 6364136223846793005
_DIFF_LCG_INC = 1442695040888963407
_U64_MASK = (1 << 64) - 1

# Zero-padded decimal width of the line numbers that make the shuffled pair's
# lines distinct (the prose recipe's paragraph lines are byte-identical, so an
# un-numbered line shuffle would be a no-op).
_DIFF_LINE_NUMBER_WIDTH = 6


def diff_pair_near_identical(target_bytes: int) -> tuple[str, str]:
    """``(a, b)``: the prose corpus vs itself with six scattered line-level
    edits (four word-swapped replacement lines, one deleted line, one inserted
    word-swapped line) at the non-dyadic fractions above. The line-level edit
    shape a re-diff of an edited document pays for; at 256 KiB this is the size
    where ``difflib`` takes seconds (measured: 3.1 s) and tors single-digit
    milliseconds."""
    a = prose(target_bytes)
    lines = a.split("\n")
    n = len(lines)
    old_word, new_word = _DIFF_WORD_SWAP
    replace_at = {num * n // den for num, den in _DIFF_REPLACE_FRACTIONS}
    delete_at = _DIFF_DELETE_FRACTION[0] * n // _DIFF_DELETE_FRACTION[1]
    insert_at = _DIFF_INSERT_FRACTION[0] * n // _DIFF_INSERT_FRACTION[1]
    out: list[str] = []
    for idx, line in enumerate(lines):
        if idx in replace_at:
            out.append(line.replace(old_word, new_word))
        elif idx == delete_at:
            continue
        else:
            out.append(line)
        if idx == insert_at:
            out.append(_PROSE_SENTENCE.replace(old_word, new_word))
    return a, "\n".join(out)


def diff_pair_shuffled(target_bytes: int) -> tuple[str, str]:
    """``(a, b)``: the prose corpus with every paragraph line numbered (making
    the lines distinct; see ``_DIFF_LINE_NUMBER_WIDTH``), vs the same numbered
    lines permuted by the deterministic LCG Fisher-Yates shuffle. The
    many-opcode shape: the character-level diff of two same-content
    different-order corpora, which is what makes the O(ops) return-marshalling
    band measurable (103,421 opcodes at 12 MiB, measured). Note: this pair is
    easy for the Myers engine: every line is unique (numbered), so the
    preflight anchors them and the diff stays fast at every size."""
    a = prose(target_bytes)
    lines = [
        "" if not line else f"{idx:0{_DIFF_LINE_NUMBER_WIDTH}d} {line}"
        for idx, line in enumerate(a.split("\n"))
    ]
    first = "\n".join(lines)
    state = _DIFF_LCG_SEED
    for i in range(len(lines) - 1, 0, -1):
        state = (state * _DIFF_LCG_MUL + _DIFF_LCG_INC) & _U64_MASK
        j = state % (i + 1)
        lines[i], lines[j] = lines[j], lines[i]
    return first, "\n".join(lines)


def diff_pair_char_shuffled(target_bytes: int) -> tuple[str, str]:
    """``(a, b)``: the prose corpus vs the same characters permuted by the
    deterministic LCG Fisher-Yates, the hard Myers shape. Where the
    line-shuffled pair's unique numbered lines give the preflight cheap
    anchors, a character permutation of prose has almost none (prose is
    dominated by a small alphabet), so the bounded search's work grows
    superlinearly with size; measured on the dev box, ambient load 2.7:
    50k chars 0.33 s, 100k 1.06 s, and the ladder in the api.md diff
    section (the cost curve ``deadline_ms`` exists to bound). The
    ``diff_opcodes`` deadline test's slow pair is built from this: small
    enough to build in milliseconds, hard enough that its unbounded diff
    costs ~1-3 s while ``deadline_ms=50`` returns in tens of milliseconds."""
    a = prose(target_bytes)
    chars = list(a)
    state = _DIFF_LCG_SEED
    for i in range(len(chars) - 1, 0, -1):
        state = (state * _DIFF_LCG_MUL + _DIFF_LCG_INC) & _U64_MASK
        j = state % (i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return a, "".join(chars)


# --- search pattern sets ------------------------------------------------------------
#
# The shared pattern sets for ``tors.find_patterns``'s wall/GIL cells.
# ``benches/search.rs`` mirrors both tuples so bench numbers and Python-side
# cell numbers cross-reference on the same patterns.

# The dense set: seventeen words drawn from the prose sentence, every one
# matching once per sentence (and none a substring of another), so over the
# prose corpus this is the matches-heavy shape (68 matches per 666-byte unit,
# ~1.28M matches at 12 MiB) that makes the O(matches) return marshalling
# measurable.
SEARCH_DENSE_PATTERNS: tuple[str, ...] = (
    "quarterly",
    "oil",
    "sample",
    "interval",
    "field",
    "outages",
    "adjusted",
    "bushing",
    "torque",
    "specifications",
    "changed",
    "Maintenance",
    "windows",
    "close",
    "within",
    "fourteen",
    "days",
)

# The sparse set: plausible terminology-scan words absent from the prose
# sentence. Over the plain prose corpus nothing matches (the pure-scan shape
# the bench measures); over the diff near-identical pair's edited side,
# ``"monthly"`` (the swap word) appears exactly once at 12 MiB (measured:
# the inserted line carries it; the builder's four replace positions all
# land on the corpus's empty separator lines at that size, so they are
# no-ops there; the diff builder's own fraction arithmetic, not a
# search-side choice). The few-matches shape the GIL cell measures.
SEARCH_SPARSE_PATTERNS: tuple[str, ...] = ("monthly", "weekly", "annually")

# The escape-parity scan's needle and corpora:
# ``tors.contains_unescaped`` / ``tors.find_unescaped`` answer, over raw bytes,
# whether a six-byte escape text is "live" (preceded by an even run of
# backslashes) or literal text. ``benches/search.rs`` mirrors both constants
# (the needle and the false-positive injection unit).
UNESCAPED_NEEDLE: bytes = b"\\u0000"

# orjson's rendering of the literal six-character TEXT "\u0000": the
# backslash itself escaped, so the text spans SEVEN bytes (two backslashes
# then ``u0000``) and the needle occurs once, at +1, behind a single
# backslash — an odd run, a rejected hit. Every occurrence in the
# false-positive corpus is therefore a false positive: the exact shape a
# confirm-by-re-parse walk exists to clear, and the hit-dense workload the
# bench and the GIL/wall cells drive (a corpus of real NUL escapes would
# answer at the first hit and measure nothing).
_ESCAPE_LITERAL_TEXT = "\\\\u0000"


def unescaped_false_positive(target_bytes: int) -> bytes:
    """Prose with one literal escape text (the seven-byte two-backslash
    rendering) injected per sentence: pure ASCII, deterministic,
    unit-quantized like every ``reference`` corpus, and every needle
    occurrence sits behind an odd backslash run, so the scan rejects every
    hit and runs to the end — the worst case for both wall time and GIL
    release (no early exit), at a realistic orjson false-positive density
    (one literal per 166-byte prose sentence: 173.5 bytes of corpus per
    injection once the seven-byte literal and the paragraph break are
    amortized)."""
    return _repeat_to(target_bytes, (_PROSE_SENTENCE + _ESCAPE_LITERAL_TEXT) * 4 + "\n\n").encode(
        "utf-8"
    )


# --- content_hash object corpus -------------------------------------------------------
#
# The JSON-shaped object tree for ``tors.content_hash``'s cells: the 1 MiB
# parity case in ``tests/test_content_hash.py``, the 12 MiB GIL cell in
# ``tests/test_gil_release.py``, and the wall cells in
# ``tests/test_performance.py``. A document dict of records, each a pure
# function of its index (the no-rng determinism every corpus here follows):
# ``{"id": int, "name": str, "note": str, "score": float, "tags": list[str],
# "active": bool}``, the str-heavy shape a serialized API response or a model
# batch row actually has. The ``note`` carries the shared prose sentence twice
# so the payload bytes cross-reference the same recipe every other corpus
# family measures.
#
# Sizing: ``target_bytes`` counts the CANONICAL form's bytes
# (``json.dumps(record, sort_keys=True, separators=(",", ":"))``), quantized
# to whole records via the canonical size of record 0, computed at call time
# from the builder itself (the same dynamic-unit idiom ``_repeat_to`` uses;
# the ``id`` and ``name`` fields stay fixed-width, and the ``score`` repr is
# fixed-width per residue class, so record 0's size is representative to
# within a few bytes across any build).


def _content_record(i: int) -> dict[str, object]:
    """Record ``i``: every field a pure function of ``i``, no rng."""
    return {
        "id": i,
        "name": f"record-{i:06d}",
        "note": _PROSE_SENTENCE * 2,
        "score": (i % 40) * 0.125,
        "tags": ["alpha", "beta"] if i % 2 else [],
        "active": i % 3 == 0,
    }


def content_object(target_bytes: int) -> dict[str, object]:
    """The ``tors.content_hash`` corpus at ``target_bytes`` of canonical form:
    ``{"schema": 2, "count": n, "records": [...]}`` with ``n`` whole records
    (``max(1, target // per-record canonical bytes)``, so a 12 MiB target
    lands within one record of 12 MiB of canonical output)."""
    unit = len(json.dumps(_content_record(0), sort_keys=True, separators=(",", ":"))) + 1
    n = max(1, target_bytes // unit)
    return {"schema": 2, "count": n, "records": [_content_record(i) for i in range(n)]}


# --- shared differential oracles -------------------------------------------------------
#
# The brute-force references and structural checkers that more than one gate
# needs, in one place so the gates cannot drift apart: the leftmost-longest
# search and replace oracles (pure-Python, character space, independent of
# every implementation detail on the tors side (bytes, automata, offset
# mapping), and the difflib-shape opcode validity checker (works over any
# token sequence: a ``str`` for the char-level diff, a ``list[str]`` of
# lines for the line-level one).


def _lcs_len(a: str, b: str) -> int:
    """Longest-common-subsequence length by the classic O(len(a)·len(b))
    rolling-row DP: an algorithm sharing no machinery with ``similar``'s
    Myers engine, so agreement between the two is evidence about the
    contract (M is maximal), not a shared bug."""
    if not a or not b:
        return 0
    prev = [0] * (len(b) + 1)
    for ch in a:
        cur = [0]
        extend = cur.extend  # the DP's whole body: one row per char of a
        for j, bj in enumerate(b, start=1):
            extend((prev[j - 1] + 1,) if ch == bj else (max(prev[j], cur[j - 1]),))
        prev = cur
    return prev[-1]


def reference_is_grounded_fuzzy(claim: str, source: str, threshold: float) -> bool:
    """The pure-Python model of ``tors.is_grounded(fuzzy=True)``'s documented
    contract: the exact-containment floor, then the best region score over
    the stride-``len(claim)//2`` windows of ``source`` (the truncated tail
    window included), then (when the coarse best falls short) the bounded
    refinement pass: the top 64 windows scoring >= 0.5 (by
    ``(score, start)``, the streaming keep-K-largest set; the truncated tail
    competes like any other), each re-scanned at fine stride
    ``max(1, L // 16)`` across ``[w - L//2, min(w + L//2, n - L)]``, the grid
    always extended to the range's upper end. Windows with identical content
    dedup at admission (the first occurrence takes the seat): content-equal
    windows refine identically, so repetitive filler cannot flood the cap
    and starve a distinct near-match region. Every coarse window is scored:
    the implementation's early break at ``best >= threshold`` is
    verdict-equivalent, since ``best`` only ever rises and the comparison is
    the same at the end; likewise the refinement's best-first order and
    early break, so this model scans each candidate's full fine range and
    still lands on the identical verdict.

    Every window in the windowed regime (``len(source) > len(claim)``) is
    scored as the claim-length region it truncates: ``2*M / (2*L)`` with
    ``M`` the window's LCS length against the claim, so a full window scores
    ``2*M/(L + L)`` (the difflib shape over equal-length operands) and the
    truncated tail window scores the same ``M/L`` -- its missing chars are
    mismatches, never a discounted ``L + len(window)`` denominator, which
    would inflate a source that just ends partway through the evidence and
    make the verdict depend on where the evidence sits (without that,
    the same 76%-of-claim tail scored 0.861 flush with the end and 0.756
    mid-source). ``len(source) <= len(claim)`` keeps the
    one direct whole-source difflib ratio ``2*M/(m + n)``: a different,
    pinned convention (the unwindowed difflib-parity lane in
    ``test_grounded.py``), the boundary between the two sitting exactly at
    ``len(source) == len(claim)`` where both formulas agree.
    ``M`` here is the LCS length from the independent DP above, not
    difflib's anchored matching blocks: tors's ``M`` is the maximal one on
    the small-input regime (``M == LCS`` there, the minimal-edit-script
    consequence of the
    Myers engine), so this oracle is exact on the repeated-character
    inputs where difflib's own recursion can pick a smaller-but-valid ``M``
    (the pinned ``"010"``/``"120"`` divergence class in the grounded tests).
    Past the bounded search's limits — large hard inputs — tors's ``M`` can
    undercount the true LCS (the documented bounded property;
    the size ladder in tests/test_similarity.py), so this oracle's exactness
    is a small-input claim, not a universal one."""
    if not claim:
        return True
    if claim in source:
        return True  # the exact-containment floor
    m, n = len(claim), len(source)
    if n <= m:
        # No windowing possible: one direct comparison, the same convention.
        return 2 * _lcs_len(claim, source) / (m + n) >= threshold
    stride = max(m // 2, 1)
    best = 0.0
    band: list[tuple[float, int]] = []  # (score, char start), full + tail
    kept_windows: list[str] = []  # the band's contents, in scan order: dedup
    start = 0
    while True:
        end = min(start + m, n)
        window = source[start:end]
        # 2*M/(2*m): identical for full windows (end - start == m) and the
        # truncated tail (missing chars are mismatches).
        score = _lcs_len(claim, window) / m
        best = max(best, score)
        if score >= 0.5 and window not in kept_windows:
            band.append((score, start))
            kept_windows.append(window)
        if end == n:
            break
        start += stride
    if best >= threshold:
        return True
    # The candidate set: top 64 by (score, start): the same set the
    # implementation's streaming keep-K-largest maintains.
    candidates = sorted(band, key=lambda c: (c[0], c[1]), reverse=True)[:64]
    fine = max(m // 16, 1)
    for w in [c[1] for c in candidates]:
        if best >= threshold:
            break
        lo = max(0, w - m // 2)
        hi = min(w + m // 2, n - m)
        if lo > hi:
            continue
        starts = list(range(lo, hi + 1, fine))
        if starts[-1] != hi:
            starts.append(hi)  # the grid alone could leave a fine-1 gap at hi
        for fstart in starts:
            best = max(best, _lcs_len(claim, source[fstart : fstart + m]) / m)
    return best >= threshold


def reference_find_patterns(patterns: list[str], text: str) -> list[tuple[int, int, int]]:
    """The leftmost-longest oracle: a brute-force, non-overlapping reference,
    O(len(text) · len(patterns)) over character positions, pure Python ``str``
    operations (``startswith`` at an index is char-space by definition), so it is
    independent of every implementation detail on the tors side (bytes,
    automata, offset mapping). Among patterns matching at a position, the
    strictly-longer one replaces the current best, so an equal-length tie
    (only possible for byte-identical duplicates) keeps the first index."""
    matches: list[tuple[int, int, int]] = []
    pos = 0
    while pos < len(text):
        best_len = 0
        best_idx = -1
        for idx, pattern in enumerate(patterns):
            if len(pattern) > best_len and text.startswith(pattern, pos):
                best_len = len(pattern)
                best_idx = idx
        if best_idx >= 0:
            matches.append((pos, pos + best_len, best_idx))
            pos += best_len
        else:
            pos += 1
    return matches


def reference_replace_many(text: str, replacements: dict[str, str]) -> str:
    """The simultaneous-replace oracle: brute-force leftmost-longest,
    non-overlapping replacement over character positions: at each position
    the longest key that matches wins (dict order cannot matter: two distinct
    keys of the same length can never both match at one position), the scan
    resumes at the consumed span, and replacement output is never re-scanned
    (the value is emitted and the scan moves on; the no-cascade rule).
    Keys are assumed non-empty (tors refuses empty keys at the boundary)."""
    out: list[str] = []
    pos = 0
    while pos < len(text):
        best_len = 0
        best_new: str | None = None
        for old, new in replacements.items():
            if len(old) > best_len and text.startswith(old, pos):
                best_len = len(old)
                best_new = new
        if best_new is not None:
            out.append(best_new)
            pos += best_len
        else:
            out.append(text[pos])
            pos += 1
    return "".join(out)


def reference_first_invalid_charset(items: Sequence[str], first: str | None, rest: str) -> int:
    """The membership-loop oracle for ``tors.first_invalid_charset``: the
    positional rule spelled directly in pure Python. ``first`` (when given)
    is the set of codepoints allowed at position 0, ``rest`` the set allowed
    at every position after it (and at position 0 too when ``first`` is
    ``None``, the uniform spelling); an empty item is an offender; the
    answer is the first offending item's index, ``-1`` when all pass. The
    membership test is per codepoint (``ch in set`` over a one-codepoint
    needle is exact membership, never substring semantics), and the whole
    oracle shares no machinery with the tors side (bitmaps, sorted vectors,
    bytes-vs-codepoints), so agreement is evidence about the contract."""
    for idx, item in enumerate(items):
        if not item:
            return idx
        allowed_first = rest if first is None else first
        if item[0] not in allowed_first:
            return idx
        if any(ch not in rest for ch in item[1:]):
            return idx
    return -1


def reference_first_invalid_offender(
    items: Sequence[str], first: str | None, rest: str
) -> tuple[int, int, str] | None:
    """The offender-detail oracle for ``tors.first_invalid_offender``: the
    membership loop above re-spelled to return the detail a rejection
    message needs — ``(item_index, char_position, offending_char)`` for the
    first offending item's first offending position, ``None`` when every
    item passes. ``char_position`` counts CODEPOINTS within the item (the
    family's data model: ``item[position]`` is the offending codepoint, a
    1-char ``str``, never a byte offset), and the empty item — an offender
    with no codepoint at position 0 to name — reports ``(idx, 0, "")``: the
    char field is empty exactly when the item is. Shares no machinery with
    the tors side, so agreement is evidence about the contract."""
    for idx, item in enumerate(items):
        if not item:
            return (idx, 0, "")
        allowed_first = rest if first is None else first
        if item[0] not in allowed_first:
            return (idx, 0, item[0])
        for position, ch in enumerate(item[1:], start=1):
            if ch not in rest:
                return (idx, position, ch)
    return None


# --- the scrub_log_text oracle (the log-scrub grammar) --------------------
#
# ``tors.scrub_log_text`` is a named-rule scrubber, pinned byte-identical
# to the bounded fixed point of the reference chain below (compiled regexes
# plus the ``_cookie_headers_mask`` and ``_secret_tokens_mask`` reference
# scanners and the combined ``_auth_bearer_mask``'s bare-scheme guards), and the
# canonical rule order (the userinfo pass first, in its widest mode when
# uri_userinfo_full is selected, then pg_detail_lines' two segmenters, the
# five protocol rules: the auth-header family (strict subsumption with a
# legacy complement and independent bare-Bearer lanes), cookie_headers,
# api_key_headers, oauth_tokens, jwt_tokens,
# presigned_url_sigs — the conninfo credential pass, and the unified secret
# pass) is the documented application order of one round;
# ``reference_scrub_log_text`` repeats that round to the same bounded fixed
# point. The differential harness (tests/test_scrub_log_text_parity.py) runs
# tors against this reference — a change to any pattern, scanner, order, or
# round budget is a deliberate grammar change landed in both files together,
# never a silent tors behavior change.
# Both the real-newline and repr-escaped `DETAIL:` gutters share the flat
# character class `[ \t|+]*` (the exact same byte language as
# `(?:[ \t]*[|+][ \t]*)*[ \t]*` and `src/scrub_impl.rs::escaped_detail_prefix_end`),
# keeping Python's backtracking engine linear on long gutter misses.
_PG_DETAIL_GUTTER = r"[ \t|+]*"
_PG_DETAIL_RE = re.compile(rf"^{_PG_DETAIL_GUTTER}DETAIL:.*$", re.MULTILINE)
_PG_DETAIL_ESCAPED_PREFIX = rf"(?:\\r)?\\n{_PG_DETAIL_GUTTER}DETAIL:"
_PG_DETAIL_ESCAPED_RE = re.compile(
    _PG_DETAIL_ESCAPED_PREFIX + r".*?(?=(?:\\r)?\\n|['\"][)\]]*\s*$|$)",
    re.MULTILINE,
)
#: The two authority delimiter tiers the live `is_authority_hard_terminator`
#: and `is_authority_log_delimiter` spell: the unconditional hard terminators
#: (RFC 3986 §3.2 plus the unencoded framing characters; Python whitespace is
#: tested separately) and the log delimiters, which end an authority only before
#: its first `:`. `_URI_CRED_RE` below derives its character classes directly
#: from these frozensets so the oracle keeps one source of truth.
_AUTHORITY_HARD_TERMINATORS = frozenset('/?#"<>{}[]')
_AUTHORITY_LOG_DELIMITERS = frozenset("&;,'()")
#: The canonical-port boundary's byte classes, spelled explicitly so the oracle
#: is ASCII-strict without relying on ``str.isalnum`` (which accepts non-ASCII
#: letters and digits where the live ``u8::is_ascii_*`` predicates do not).
_ASCII_LETTERS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_ASCII_ALNUM_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)
_ASCII_DIGITS = frozenset("0123456789")
_ASCII_HOST_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
)
_ASCII_KV_KEY_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-"
)
_AUTHORITY_HARD_CLASS = "".join(
    re.escape(c) for c in sorted(_AUTHORITY_HARD_TERMINATORS)
)
_AUTHORITY_USER_STOP_CLASS = "".join(
    re.escape(c)
    for c in sorted(_AUTHORITY_HARD_TERMINATORS | _AUTHORITY_LOG_DELIMITERS)
)
_URI_CRED_RE = re.compile(
    rf"(\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:{_AUTHORITY_USER_STOP_CLASS}]*)"
    rf":([^\s{_AUTHORITY_HARD_CLASS}]+)"
)
_URI_ESCAPED_DETAIL_RE = re.compile(_PG_DETAIL_ESCAPED_PREFIX)
#: The `uri_userinfo_full` anchor: a scheme run behind a Python `\b` word
#: boundary, ending at `://`. Same scheme grammar as `_URI_CRED_RE`, with no
#: username/password tail, so the widest mode sees the passwordless
#: authorities the password rule cannot.
_URI_FULL_RE = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://")

#: The shared credential parameter names (``aws_secret_access_key`` plus the
#: password-family names; ``sslpassword`` is the client-TLS key's passphrase).
#: Spelled once here too and interpolated into the compiled patterns below.
_CRED_PARAM_NAMES = (
    "aws_secret_access_key",
    "password",
    "passphrase",
    "passwd",
    "pwd",
    "sslpassword",
)

#: The credential value grammar, shared by every anchor of the conninfo
#: pass: a single-quoted string (``\'``/``\\`` escapes and SQL's ``''``
#: doubling), a double-quoted string (the same with ``"``), or an
#: unquoted token to whitespace/``&``. ``[ \t]*`` may surround the ``=``
#: (PostgreSQL's own conninfo grammar tolerates ``password = 'x'``).
#:
#: The unquoted class is unchanged for real plaintext. The ``***`` alternative
#: ahead of it is the already-masked fixed point: it hands the replacement
#: function exactly the mask and leaves the canonical trailing punctuation
#: (``,``/``;``, or a repr's ``)``/``]``/``}`` closers with an optional
#: trailing ``,``/``;``) outside the match, so re-scrubbing a mask never eats
#: the punctuation that follows it. Anything else after the mask is value
#: content, so the unquoted alternative still wins and the pass fails closed.
_CRED_VALUE = (
    r"'(?:[^'\\]|\\.|'')*'(?:(?=(?:[,;]|[)\]}]+[,;]?)?(?=[\s&]|$))|[^\s&]+)"
    r"|\"(?:[^\"\\]|\\.|\"\")*\"(?:(?=(?:[,;]|[)\]}]+[,;]?)?(?=[\s&]|$))|[^\s&]+)"
    r"|\*\*\*(?=(?:[,;]|[)\]}]+[,;]?)(?=[\s&]|$))"
    r"|[^\s&]+"
)
_CRED_EQ = r"[ \t]*=[ \t]*"

#: The protocol rules' value classes: everything up to the structural
#: punctuation that ends the value (whitespace, quotes, backslash; plus
#: ``,``/``;`` for headers and ``&`` for OAuth parameters).
_AUTH_VALUE = r"[^\s,;\"'\\]+"
#: The OAuth value class adds the escape grammar the other protocol values
#: do not need: a backslash escape is credential content (``\u005a``,
#: ``\/``, ``\\``), so JSON/repr/escaped values mask whole instead of
#: stopping at the first backslash. A normal quoted frame consumes every
#: escape, quote-bearing ones included, and an unquoted value stops before
#: quote-bearing escapes. In escaped JSON, a quote-bearing escape followed
#: by credential content is content; one followed by the end or a delimiter
#: ends the value BEFORE its backslash. A quote before a structural closer is
#: content when a later escaped quote arrives before the next delimiter;
#: otherwise it is the closing frame. Consuming ``\\`` as a pair is what lets
#: a value ending in an escaped backslash still close at a following quote.
_OAUTH_QUOTED_VALUE = r"(?:[^\s,;&\"'\\]|\\[\s\S])+"
_OAUTH_ESCAPED_VALUE = (
    r"(?:[^\s,;&\"'\\]|\\[^\"']|\\[\"'](?![\s,;&}\])\"']|$)"
    r"|\\[\"'](?=[}\])])(?=(?:[^\s,;&\"'\\]|\\[^\"'])*\\[\"']))+"
)
_OAUTH_VALUE = r"(?:[^\s,;&\"'\\]|\\[^\"'])+"

#: The header spellings the auth-header family frames, longest first. Shared
#: by `_auth_headers_value` (the `auth_headers` lane) and the extended lane, so
#: the two cannot disagree about which names are credentials.
#: `proxy_authorization` is the flattened dump's underscore spelling of
#: `Proxy-Authorization`; its last 13 characters are `authorization`, so the
#: longest-first order is what keeps the full name the one that matches.
#: Never `WWW-Authenticate`, `Proxy-Authenticate`, or `Authentication-Info`.
_AUTH_HEADER_NAMES: tuple[str, ...] = (
    "proxy-authorization",
    "proxy_authorization",
    "authorization",
)


class _PreservedAnchors(NamedTuple):
    """Anchor families whose owning lane is active, mirroring the Rust
    `PreservedAnchors`. `auth_legacy` is enabled whenever `auth_headers` is
    active so nested legacy auth headers (hyphen-prefixed, Unicode-folded, and
    scheme-carrying canonical frames) are preserved for the legacy lane. Valid
    PEM private-key headers are preserved unconditionally in `_is_anchor_at`,
    independent of these flags."""

    cookie: bool = False
    oauth: bool = False
    api_key: bool = False
    auth_strict: bool = False
    auth_extended: bool = False
    auth_legacy: bool = False

    def any(self) -> bool:
        return (
            self.cookie
            or self.oauth
            or self.api_key
            or self.auth_strict
            or self.auth_extended
            or self.auth_legacy
        )


_ANCHORS_NONE = _PreservedAnchors()

#: The ``Authorization`` header frame prefix: the name (case-insensitive) with
#: an optional quote frame on either side (JSON/repr/escaped spellings), the
#: delimiter, and an optional value quote frame. The historical framed arm is
#: `Authorization` behind `:`; the named arm admits `proxy_authorization`
#: behind `:` or `=`, and the other shared names behind `=`, which is how the
#: flattened dump's underscore spelling and the wire's `Proxy-Authorization=`
#: mask (`_auth_headers_value` applies the left boundaries, parses the scheme
#: and value separately, and applies the bare `=`-frame `&` stop). The
#: standalone scheme arm is a separate grammar (`_bare_scheme_value`). Both
#: framed arms apply their left boundary in `_auth_headers_value`, including
#: the odd-backslash `\n`/`\r`/`\t` escaped-line-separator carve-out.
_AUTH_HEADER_FRAME_RE = re.compile(
    r"(?:(?P<framed>Authorization(?P<framed_key_quote>\\?[\"'])?[ \t]*:[ \t]*)"
    r"|(?P<named>(?P<named_name>"
    + "|".join(_AUTH_HEADER_NAMES)
    + r")(?P<named_key_quote>\\?[\"'])?[ \t]*(?P<delimiter>[:=])[ \t]*))"
    r"(?P<value_quote>\\?[\"'])?",
    re.IGNORECASE,
)
_LEGACY_AUTH_SCHEME_RE = re.compile(r"Bearer|Token|Basic", re.IGNORECASE)

#: The standalone ``<scheme> <value>`` arm of `auth_headers`. Its head folds
#: Unicode like the framed arm (``Baſic``, ``ToKen``, ``Basİc``); the left
#: boundary is the ASCII word-byte check applied by `_bare_scheme_value`.
_BARE_SCHEME_RE = re.compile(
    r"(?:Bearer|Token|Basic)[ \t]+(?P<value>" + _AUTH_VALUE + r")",
    re.IGNORECASE,
)

#: The bare-scheme guards: a standalone ``<scheme> <value>`` masks only when
#: the value is at least 16 UTF-8 BYTES (the scanner's byte span) and
#: carries an ASCII digit (``is_ascii_digit``, never Unicode ``\d``).
_BARE_AUTH_MIN_VALUE_BYTES = 16

#: The OAuth/OIDC credential-parameter names, longest first: RFC 6749's
#: ``access_token``/``refresh_token``, OpenID Connect's ``id_token``, RFC
#: 6749 §2.3.1's ``client_secret``, RFC 7523 §2.2's ``client_assertion``,
#: and the camelCase JSON spellings of each.
_OAUTH_KEY_NAMES = (
    "client_assertion",
    "clientAssertion",
    "refresh_token",
    "client_secret",
    "refreshToken",
    "access_token",
    "clientSecret",
    "accessToken",
    "id_token",
    "idToken",
)
_OAUTH_TOKEN_RE = re.compile(
    r"((?:(?a:(?<![A-Za-z0-9_]))|(?-i:(?<=\\[nrt])))(?:" + "|".join(_OAUTH_KEY_NAMES) + r")"
    r"[ \t]*(?:\\?[\"'])?[ \t]*[=:][ \t]*"
    r"(?:(?P<quoted>[\"'])|(?P<escaped>\\[\"']))?)"
    r"((?(quoted)"
    + _OAUTH_QUOTED_VALUE
    + r"|(?(escaped)"
    + _OAUTH_ESCAPED_VALUE
    + r"|"
    + _OAUTH_VALUE
    + r")))",
    re.IGNORECASE,
)

#: A bare JWS compact token: three base64url segments, each opened by the
#: base64url spelling of ``{"``, at word boundaries (so a three-label
#: hostname never matches).
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")

#: Presigned-URL signature parameters, longest name first (``signature``
#: and ``sig`` are suffixes of the vendor-prefixed ones). The value class is
#: ASCII-scoped (``(?a:...)``): the live scanner's ``is_signature_value_byte``
#: is a byte test, so a Unicode case fold such as ``ſ`` must not continue a
#: signature value the scanner ends at that byte.
_PRESIGNED_SIG_NAMES = (
    "x-amz-security-token",
    "x-goog-signature",
    "x-amz-signature",
    "signature",
    "sig",
)
_PRESIGNED_SIG_RE = re.compile(
    r"((?a:(?<![A-Za-z0-9_]))(?:" + "|".join(_PRESIGNED_SIG_NAMES) + r")=)"
    r"(?a:([0-9A-Za-z_%\-+/][0-9A-Za-z_%\-+/=]*))",
    re.IGNORECASE,
)

#: The presigned-signature continuation value class, as a membership set.
_PRESIGNED_SIG_VALUE_CHARS: frozenset[str] = frozenset(
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_%-+/="
)

#: The EXTENDED credential-key set the ``uri_query_creds_extended`` rule
#: masks: the shared six plus the ops-standard query-parameter names and
#: the evidenced cloud, webhook, OAuth, and signing credential names (the
#: published scanner lists, transcribed and closed — see
#: src/scrub_impl.rs for the sources and the judicious cuts). A SUPERSET
#: of ``_CRED_PARAM_NAMES``; spelled longest-first like the scanner's
#: table (the alternation is spelled in this same order: it backtracks
#: either way, but each documented prefix pair's longer name is tried
#: before its prefix — ``pwd`` before ``pw`` (detect-secrets' own
#: spelling), ``secret_access_key``/``secret_key`` before ``secret``,
#: ``auth_token`` before ``auth``, ``signing_secret`` before ``sig`` —
#: off the backtracking path).
_CRED_PARAM_NAMES_EXTENDED = (
    "aws_secret_access_key",
    "aws_session_token",
    "secret_access_key",
    "client_assertion",
    "signing_secret",
    "webhook_secret",
    "client_secret",
    "session_token",
    "refresh_token",
    "access_token",
    "bearer_token",
    "oauth_token",
    "private_key",
    "account_key",
    "sslpassword",
    "passphrase",
    "access_key",
    "secret_key",
    "shared_key",
    "auth_token",
    "sas_token",
    "password",
    "api_key",
    "passkey",
    "apikey",
    "secret",
    "passwd",
    "token",
    "auth",
    "key",
    "sig",
    "pwd",
    "pw",
)

#: The conninfo credential pass, the live chain's single combined regex:
#: the value is either a libpq single-quoted string (spaces allowed,
#: ``\'``/``\\`` escapes honored) or an unquoted token to whitespace/``&``
#: (deliberately NOT stopping at ``@``; a password may legally contain an
#: unencoded ``@``), and names are ASCII case-insensitive (``(?a:...)`` keeps
#: CPython from Unicode-folding ``ſ``/``İ``/``ı``/``K`` into ASCII letters
#: while keeping ``\s`` Unicode-aware in the value class).
_URI_PARAM_CRED_RE = re.compile(
    r"((?:[?&]|(?a:(?<![A-Za-z0-9_])))(?a:"
    + "|".join(_CRED_PARAM_NAMES)
    + r")"
    + _CRED_EQ
    + r")("
    + _CRED_VALUE
    + r")",
    re.IGNORECASE,
)

#: The two anchor grammars of the SAME pass, split for rule selection: the
#: ``uri_query_creds`` name selects the URI-query ``[?&]`` anchor, the
#: ``libpq_conninfo_creds`` name the libpq keyword lookbehind — the live
#: chain has no rule granularity, so this split is the named-rule surface's
#: own contract (documented in src/scrub_impl.rs). Both selected (``rules
#: =None`` included) runs the COMBINED pattern above ONCE, never the two
#: splits sequentially — the combined leftmost-first scan is the live
#: chain's semantics, and a split pass's ``***`` splice must not become a
#: new anchor for the next.
_URI_QUERY_ANCHOR_CRED_RE = re.compile(
    r"([?&](?a:" + "|".join(_CRED_PARAM_NAMES) + r")" + _CRED_EQ + r")(" + _CRED_VALUE + r")",
    re.IGNORECASE,
)
_LIBPQ_KEYWORD_ANCHOR_CRED_RE = re.compile(
    r"((?a:(?<![A-Za-z0-9_]))(?a:"
    + "|".join(_CRED_PARAM_NAMES)
    + r")"
    + _CRED_EQ
    + r")("
    + _CRED_VALUE
    + r")",
    re.IGNORECASE,
)

#: The extended rule's own anchor split: the SAME ``[?&]`` URI-query
#: anchor over the extended key set (the shared six included).
_URI_QUERY_ANCHOR_CRED_EXTENDED_RE = re.compile(
    r"([?&](?a:"
    + "|".join(_CRED_PARAM_NAMES_EXTENDED)
    + r")"
    + _CRED_EQ
    + r")("
    + _CRED_VALUE
    + r")",
    re.IGNORECASE,
)

#: The three-name combined pass, the live chain's single leftmost-first
#: scan when the anchor/key-set selections MIX (the extended query rule
#: with the libpq lookbehind, or the shared query rule with either): the
#: query anchor matches the WIDEST selected key set (extended ⊇ shared),
#: the lookbehind always the shared six.
_URI_QUERY_AND_LIBPQ_CRED_EXTENDED_RE = re.compile(
    r"((?:[?&](?a:" + "|".join(_CRED_PARAM_NAMES_EXTENDED) + r")"
    r"|(?a:(?<![A-Za-z0-9_]))(?a:" + "|".join(_CRED_PARAM_NAMES) + r"))"
    + _CRED_EQ
    + r")("
    + _CRED_VALUE
    + r")",
    re.IGNORECASE,
)

#: The BARE query anchor of the ``uri_query_creds_bare`` rule: the SAME
#: extended key set at byte 0 as well as behind ``?``/``&``. ``^`` without
#: ``re.MULTILINE`` anchors at string start only, which is exactly the
#: scanner's ``start == 0`` condition (a line start is NOT an anchor).
_URI_QUERY_ANCHOR_CRED_EXTENDED_BARE_RE = re.compile(
    r"((?:^|[?&])(?a:"
    + "|".join(_CRED_PARAM_NAMES_EXTENDED)
    + r")"
    + _CRED_EQ
    + r")("
    + _CRED_VALUE
    + r")",
    re.IGNORECASE,
)

#: The bare-anchor pass combined with the libpq lookbehind: the bare query
#: anchor matches the extended set, the lookbehind the shared six, in ONE
#: leftmost-first scan.
_URI_BARE_AND_LIBPQ_CRED_EXTENDED_RE = re.compile(
    r"((?:(?:^|[?&])(?a:"
    + "|".join(_CRED_PARAM_NAMES_EXTENDED)
    + r")"
    r"|(?a:(?<![A-Za-z0-9_]))(?a:"
    + "|".join(_CRED_PARAM_NAMES)
    + r")"
    + r")"
    + _CRED_EQ
    + r")("
    + _CRED_VALUE
    + r")",
    re.IGNORECASE,
)


#: The accepted rule names, in canonical name order (the accepted set the
#: binding's `rules=` error names). The nine opt-in lanes are appended after
#: the default tuple, the same order `src/scrub_impl.rs`'s
#: `LOG_RULES_ALL_NAMES` publishes; pass order is separate (see
#: `reference_scrub_log_text_once`).
SCRUB_RULES: tuple[str, ...] = (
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
)

#: The opt-in lanes: never part of `rules=None`.
_OPT_IN_RULES: tuple[str, ...] = (
    "pem_key_truncated",
    "uri_userinfo_full",
    "bare_bearer",
    "uri_query_creds_bare",
    "auth_headers_extended",
    "uri_userinfo_passwordless",
    "auth_headers_strict",
    "bare_bearer_strict",
    "api_key_headers",
)

#: The `LOG_RULES_DEFAULT` preset: every high-precision rule (excluding the
#: opt-in rules in `_OPT_IN_RULES`). `rules=None` selects exactly this set.
LOG_RULES_DEFAULT: tuple[str, ...] = tuple(
    name for name in SCRUB_RULES if name not in _OPT_IN_RULES
)

#: The `LOG_RULES_ALL` preset: the default plus the opt-in lanes.
LOG_RULES_ALL: tuple[str, ...] = SCRUB_RULES


def _is_valid_host_prefix(prefix: str) -> bool:
    """Whether ``prefix`` reads as the host part of an authority: non-empty,
    every char ASCII ``[A-Za-z0-9._-]``, and at least one ASCII alphanumeric.
    The memberships are ASCII-only sets, so a non-ASCII digit or letter is a
    host miss exactly as it is for the live ``u8::is_ascii_*`` predicates."""
    return (
        bool(prefix)
        and all(ch in _ASCII_HOST_CHARS for ch in prefix)
        and any(ch in _ASCII_ALNUM_CHARS for ch in prefix)
    )


def _starts_with_kv_key_eq(rest: str) -> bool:
    """Whether ``rest`` begins with an ASCII field key immediately followed by
    ``=`` (``[A-Za-z_][A-Za-z0-9_.-]*=``), with no whitespace skipped: the
    immediate right context that makes a post-port ``&``/``;``/``,`` a
    ``key=value`` log field rather than the next byte of a password."""
    if not rest or (rest[0] not in _ASCII_LETTERS and rest[0] != "_"):
        return False
    for ch in rest[1:]:
        if ch == "=":
            return True
        if ch not in _ASCII_KV_KEY_CHARS:
            return False
    return False


def _canonical_port_end(text: str, start: int) -> int | None:
    """The end offset of a canonical port starting at ``start``, or ``None``:
    1..=5 ASCII digits, no leading ``0``, value ``1..=65_535``."""
    end = start
    while end < len(text) and end - start < 5 and text[end] in _ASCII_DIGITS:
        end += 1
    digits = text[start:end]
    if not digits or digits[0] == "0" or int(digits) > 65_535:
        return None
    return end


def _post_port_log_boundary(
    text: str,
    authority_start: int,
    first_colon: int,
    last_at_before_first_colon: int | None,
) -> int | None:
    """The offset of the log delimiter that ends a bare ported origin, or
    ``None`` when the authority cannot be told apart from a password.

    A ``scheme://host:port`` followed immediately by ``&``, ``;``, or ``,`` and
    a ``key=`` field is a URL with a glued log field, not a credential.
    Evaluated only at the authority's FIRST ``:``; a later colon or ``@`` never
    re-arms it. When that first colon is not followed by this exact
    port-and-field shape, a password carrying later ``@`` or ``:`` chars keeps
    its whole mask. The host
    prefix starts after the last ``@`` before that colon, so an email-shaped
    username does not have to look like a host. Only ``&``, ``;``, and ``,``
    count as the delimiter (never ``'``, ``(``, or ``)``), keeping the
    single-quoted repr's fail-closed whole mask."""
    host_start = (
        authority_start
        if last_at_before_first_colon is None
        else last_at_before_first_colon + 1
    )
    if host_start > first_colon or not _is_valid_host_prefix(
        text[host_start:first_colon]
    ):
        return None
    delim_pos = _canonical_port_end(text, first_colon + 1)
    if delim_pos is None or delim_pos >= len(text) or text[delim_pos] not in "&;,":
        return None
    if not _starts_with_kv_key_eq(text[delim_pos + 1 :]):
        return None
    return delim_pos


def _uri_userinfo_spans(text: str) -> list[tuple[int, int]]:
    """The `uri_userinfo` pass's edits: treat the earliest authority-inline
    repr-escaped PostgreSQL `DETAIL:` marker (sharing
    `_PG_DETAIL_ESCAPED_PREFIX` with `pg_detail_lines`) as an unconditional
    fail-closed boundary, or otherwise split at the last `@` within the
    authority component (before a hard terminator or EOF). The username stops
    at either delimiter tier; the password stops only at a hard terminator.
    A bare ported origin whose glued `key=` field is recognized by
    `_post_port_log_boundary` emits no edit, so the field's `@` survives for
    the contact-email pass."""
    spans: list[tuple[int, int]] = []
    pos = 0
    n = len(text)
    while (m := _URI_CRED_RE.search(text, pos)) is not None:
        tail = m.group(2)
        auth_start = m.start(2)
        auth_end = m.end(2)
        detail_m: re.Match[str] | None = None
        if "\\n" in tail:
            # A marker starting before `auth_end` ends at most after the
            # `[ \t|+]*` gutter following `auth_end` plus `DETAIL:`. Bounding
            # `endpos` keeps the oracle linear on inputs with many `\n` misses.
            scan_end = auth_end
            while scan_end < n and text[scan_end] in " \t|+":
                scan_end += 1
            detail_m = _URI_ESCAPED_DETAIL_RE.search(
                text, auth_start, scan_end + len("DETAIL:")
            )
        if detail_m is not None and detail_m.start() < auth_end:
            end = detail_m.start()
        else:
            at_rel = tail.rfind("@")
            end = auth_start + at_rel if at_rel > 0 else auth_start
            if at_rel > 0:
                group = m.group(1)
                authority_start = m.start(1) + group.index("://") + 3
                at_before_colon = group.rfind("@")
                delim_pos = _post_port_log_boundary(
                    text,
                    authority_start,
                    m.end(1),
                    None if at_before_colon < 0 else m.start(1) + at_before_colon,
                )
                if delim_pos is not None and delim_pos < end:
                    pos = auth_start
                    continue
        if end <= auth_start:
            pos = auth_start
            continue
        spans.append((auth_start, end))
        pos = end
    return _except_correlation_tokens(text, spans)


def _uri_userinfo_mask(text: str) -> str:
    """The `uri_userinfo` pass: the password of a `user:password` authority
    masks, username and host staying verbatim."""
    return _splice_spans(text, _uri_userinfo_spans(text))


def _escaped_detail_starts_at(text: str, pos: int, authority_start: int) -> bool:
    """True when `text[pos:]` opens the repr-escaped `DETAIL:` marker
    (`(?:\\r)?\\n[ \\t|+]*DETAIL:`, the gutter grammar
    `_PG_DETAIL_ESCAPED_PREFIX` spells), bottoming out at a marker whose `\n`
    is not the second half of a `\r\n` pair already tested from its `\r`."""
    if text.startswith("\\r\\n", pos):
        i = pos + 4
    elif text.startswith("\\n", pos) and not (
        pos >= authority_start + 2 and text[pos - 2 : pos] == "\\r"
    ):
        i = pos + 2
    else:
        return False
    while i < len(text) and text[i] in " \t|+":
        i += 1
    return text.startswith("DETAIL:", i)


def _has_credential_char(text: str, start: int, end: int) -> bool:
    """True when `text[start:end]` holds a userinfo char other than the `:`
    separator: a non-empty username or password. A colon-only userinfo
    (`https://:@host`) carries no credential bytes."""
    return any(ch != ":" for ch in text[start:end])


def _scan_authority(
    text: str, authority_start: int
) -> tuple[int | None, int | None, int | None]:
    """The forward scan of one authority component (the live `scan_authority`):
    `(first_colon, last_at, detail_start)`, stopping at the first hard
    terminator, the first log delimiter before the first `:`, or an escaped
    `DETAIL:` marker (or EOF). Shared by the full and passwordless masks so the
    two agree on where an authority ends.

    When `_post_port_log_boundary` recognizes a bare ported origin followed by
    a glued `key=` field, `last_at` moves back to the last `@` before the first
    `:`, so the recorded userinfo ends at the absorbed username and the field's
    `@` never anchors the widest modes."""
    last_at: int | None = None
    last_at_before_first_colon: int | None = None
    first_colon: int | None = None
    detail_start: int | None = None
    i = authority_start
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace() or ch in _AUTHORITY_HARD_TERMINATORS:
            break
        if first_colon is None and ch in _AUTHORITY_LOG_DELIMITERS:
            break
        if ch == "\\" and _escaped_detail_starts_at(text, i, authority_start):
            detail_start = i
            break
        if ch == "@":
            last_at = i
            if first_colon is None:
                last_at_before_first_colon = i
        elif ch == ":" and first_colon is None:
            first_colon = i
        i += 1
    if detail_start is None and first_colon is not None and last_at is not None:
        delim_pos = _post_port_log_boundary(
            text, authority_start, first_colon, last_at_before_first_colon
        )
        if delim_pos is not None and delim_pos < last_at:
            last_at = last_at_before_first_colon
    return first_colon, last_at, detail_start


def _uri_userinfo_full_spans(text: str) -> list[tuple[int, int]]:
    """The `uri_userinfo_full` pass's edits: mask the WHOLE userinfo segment -
    `scheme://***@host` for both `user:password` and passwordless `token`
    userinfo. One authority scan per `://` anchor tracks the last `@` (RFC
    3986 §3.2.1: the userinfo ends at the last `@` before a hard terminator
    or EOF), the first `:`, and the earliest authority-inline repr-escaped
    `DETAIL:` marker. A log delimiter also ends the authority before its
    first `:`.

    `detail_start` is never an independent match anchor: it truncates the
    mask there only after a real candidate - an `@` with a non-empty
    userinfo, or (with no `@`) a `:` whose username or password has bytes -
    and the mask then runs THROUGH the marker, the fail-closed direction
    (`https://u:p@ss\\nDETAIL:` and `postgres://user:secret\\nDETAIL:` mask
    through it; `https://example.com\\nDETAIL:`, `https://@host\\nDETAIL:`
    and `https://:\\nDETAIL:` stay untouched). Empty and colon-only userinfo
    (`https://@host`, `https://:@host`) and, without a marker, authorities
    with no `@` mask nothing, so `host:port` is never mistaken for
    userinfo."""
    spans: list[tuple[int, int]] = []
    pos = 0
    while (m := _URI_FULL_RE.search(text, pos)) is not None:
        authority_start = m.end()
        first_colon, last_at, detail_start = _scan_authority(text, authority_start)
        end: int | None = None
        if detail_start is not None:
            end = detail_start
            if last_at is not None:
                eligible = last_at > authority_start and _has_credential_char(
                    text, authority_start, last_at
                )
            else:
                eligible = first_colon is not None and _has_credential_char(
                    text, authority_start, detail_start
                )
        elif last_at is not None:
            end = last_at
            eligible = last_at > authority_start and _has_credential_char(
                text, authority_start, last_at
            )
        else:
            eligible = False
        if not eligible or end is None:
            pos = authority_start
            continue
        spans.append((authority_start, end))
        pos = end
    return _except_correlation_tokens(text, spans)


def _uri_userinfo_full_mask(text: str) -> str:
    """The `uri_userinfo_full` pass: the whole userinfo segment masks."""
    return _splice_spans(text, _uri_userinfo_full_spans(text))


def _uri_userinfo_passwordless_spans(text: str) -> list[tuple[int, int]]:
    """The `uri_userinfo_passwordless` pass's edits: a passwordless
    `scheme://token@host` authority masks its token. Fires iff the
    userinfo-ending `@` sits past the authority start AND no `:` precedes it
    in the authority, which keeps every `user:password@host` shape out of this
    lane. A canonical port glued to a `key=` field records the last `@` before
    that first colon as the userinfo end. The mask runs to an escaped `DETAIL:`
    marker when one truncates the authority, otherwise to the `@` itself."""
    spans: list[tuple[int, int]] = []
    pos = 0
    while (m := _URI_FULL_RE.search(text, pos)) is not None:
        authority_start = m.end()
        first_colon, last_at, detail_start = _scan_authority(text, authority_start)
        if (
            last_at is None
            or last_at <= authority_start
            or (first_colon is not None and first_colon < last_at)
        ):
            pos = authority_start
            continue
        end = detail_start if detail_start is not None else last_at
        spans.append((authority_start, end))
        pos = end
    return _except_correlation_tokens(text, spans)


def _uri_userinfo_passwordless_mask(text: str) -> str:
    """The `uri_userinfo_passwordless` pass: a passwordless authority's token
    masks."""
    return _splice_spans(text, _uri_userinfo_passwordless_spans(text))


def _uri_userinfo_with_passwordless_mask(text: str) -> str:
    """The fused `uri_userinfo` + `uri_userinfo_passwordless` pass: both
    scanners run over the input and their spans are unioned before the one
    splice, exactly as the live chain's shared auth/userinfo slots do."""
    spans = _merge_overlapping_spans(
        _uri_userinfo_spans(text), _uri_userinfo_passwordless_spans(text)
    )
    return _splice_spans(text, spans)


#: The candidate heads the `auth_headers` and `bare_bearer` scanners can
#: start a match with: the header names and the three scheme words. The scan
#: walks candidate heads rather than characters, so the arm checks only run
#: where a match is possible (a long log line costs one regex scan plus
#: constant work per head). `IGNORECASE` here is an accelerator only: it can
#: never miss a head the arms below accept. Each arm owns its left boundary,
#: including the named arm's escaped-line-separator carve-out, so the
#: accelerator deliberately has no lookbehind of its own.
_AUTH_BEARER_HEADS_RE = re.compile(
    r"(?:Authorization|proxy[-_]authorization|Bearer|Token|Basic)",
    re.IGNORECASE,
)

#: The `bare_bearer` scheme: ASCII case-insensitive `Bearer` ONLY, then the
#: horizontal-whitespace separator (never a newline, so no mask crosses a
#: line). Spelled as explicit character classes so the reference folds
#: exactly the letters the live scanner folds — no `IGNORECASE` extension to
#: the non-ASCII simple folds (`ſ`, `K`, `İ`, `ı`).
_BARE_BEARER_HEAD_RE = re.compile(r"[Bb][Ee][Aa][Rr][Ee][Rr][ \t]+")

#: RFC 6750 §2.1 `b64token`'s run body (`[A-Za-z0-9._~+/-]+`); the scanner
#: consumes the trailing `=*` padding separately so the right boundary is
#: checked after it.
_BARE_BEARER_TOKEN_RE = re.compile(r"[A-Za-z0-9._~+/-]+")

#: The same `b64token` body class as a character set, for the nested-scheme
#: guard's single-byte test.
_BARE_BEARER_TOKEN_BODY: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~+/-"
)

#: The punctuation that ends a `bare_bearer` token run cleanly besides
#: whitespace and end of text: the structural closers, plus the delimiters that
#: terminate a credential in prose (`!`, `?`, `#`, `&`, `|`, and a direct `:`
#: judged separately by `_is_bare_bearer_colon_terminator`). A literal escaped
#: whitespace spelling (`\n`, `\r`, `\t`) is a clean end too. `@`, `%`, `*`,
#: `(`, `[`, `{`, `<`, `$`, `^`, a backtick, and a general backslash stay
#: rejected so emails, percent-encoding, pre-masked values, and unframed
#: backticks are not credentials.
_BARE_BEARER_RIGHT_BOUNDARY = frozenset(",;'\")]}>!?#&|")

#: The bare-bearer shape floors. A strong token is >= 6 bytes (below it the
#: rule would mask ordinary words); the hyphenated shape is >= 8 and needs
#: the uppercase-`B` scheme, because short `a-b` prose ("co-signer",
#: "non-transferable") is common.
_BARE_BEARER_MIN_STRONG_BYTES = 6
_BARE_BEARER_MIN_HYPHENATED_BYTES = 8

#: The token punctuation that counts as a strong-shape tell. The hyphen is
#: excluded: it has its own shape guard.
_BARE_BEARER_STRONG_PUNCT = frozenset("_.+/=~")

#: The quote class at a key or value boundary: ``(escaped, quote_char)`` where
def _is_ascii_digit(c: str) -> bool:
    return "0" <= c <= "9"


def _is_ascii_letter(c: str) -> bool:
    return "a" <= c <= "z" or "A" <= c <= "Z"


def _is_ascii_alnum(c: str) -> bool:
    return _is_ascii_letter(c) or _is_ascii_digit(c)


def _ascii_lower(s: str) -> str:
    return "".join(chr(ord(c) + 0x20) if "A" <= c <= "Z" else c for c in s)


#: The reserved ``=``-anchored credential key names (ASCII-lowered) whose
#: left boundary is the word-byte rule: the OAuth parameter names plus the
#: shared conninfo/password-family names the live scanner's
#: ``OAUTH_KEY_NAMES``/``PARAM_NAMES`` tables carry. The header names under the
#: shared header-name rule are added by ``_is_bare_bearer_reserved_eq_key``
#: itself. Lowering here is ASCII-only, matching the live scanner's
#: ``eq_ignore_ascii_case``.
_BARE_BEARER_RESERVED_EQ_KEYS: tuple[str, ...] = tuple(
    _ascii_lower(name) for name in _OAUTH_KEY_NAMES + _CRED_PARAM_NAMES
)


def _wrapper_quote_frame(
    text: str, name_start: int, key_had_closing_quote: bool
) -> _QuoteFrame | None:
    """The quote wrapping a whole header, absent for a quoted key frame."""
    if key_had_closing_quote:
        return None
    frame = _quote_frame_before(text, name_start, 0)
    if frame is None:
        return None
    _, length = frame
    open_start = name_start - length
    if open_start == 0 or text[open_start - 1] not in _ASCII_WORD_CHARS:
        return frame[0]
    return None


def _raw_string_wrapper_quote_frame(
    text: str, name_start: int, key_had_closing_quote: bool
) -> _QuoteFrame | None:
    """The quote wrapping a whole header after a Python raw-string prefix."""
    if key_had_closing_quote or name_start < 2:
        return None
    quote = text[name_start - 1]
    prefix = name_start - 2
    if (
        quote in "\"'"
        and text[prefix] in "rR"
        and (prefix == 0 or text[prefix - 1] not in _ASCII_WORD_CHARS)
    ):
        return (False, quote)
    return None


def _is_reserved_suffix(
    lowered: str, names: tuple[str, ...], *, word_boundary: bool
) -> bool:
    """Whether ``lowered`` equals or ends with one of ``names`` at a left edge
    the owning lane's boundary rule admits: ``word_boundary`` for the historical
    word-byte rule, otherwise the shared header-name rule. One suffix test
    serves both bare-Bearer anchor guards."""
    for name in names:
        name = _ascii_lower(name)
        if not lowered.endswith(name):
            continue
        name_start = len(lowered) - len(name)
        if word_boundary:
            if name_start == 0 or lowered[name_start - 1] not in _ASCII_WORD_CHARS:
                return True
        elif _header_left_boundary_ok(lowered, name_start):
            return True
    return False


def _is_bare_bearer_reserved_eq_key(key: str) -> bool:
    """Whether ``key`` is a reserved ``=``-anchored credential name: the OAuth
    and query parameter names under the word-byte rule, and the auth and
    API-key header names under the shared header-name rule, matching the lanes
    that scrub the value behind such an anchor."""
    lowered = _ascii_lower(key)
    return _is_reserved_suffix(lowered, _BARE_BEARER_RESERVED_EQ_KEYS, word_boundary=True) or (
        _is_reserved_suffix(
            lowered, _AUTH_HEADER_NAMES + _API_KEY_HEADER_NAMES, word_boundary=False
        )
    )


def _is_bare_bearer_reserved_colon_key(key: str) -> bool:
    """Whether ``key`` names a ``key:`` frame the bare-Bearer token must not
    overwrite. Only the colon-anchored header and OAuth tables are here, each
    behind the left boundary of the lane that scans it: ``authorization`` and
    the OAuth key names under the word-byte rule (so ``x-proxy-authorization:``
    is spared while ``x-proxy_authorization:`` is not), and the auth, cookie,
    and API-key header names under the shared header-name rule. The
    query-parameter table is deliberately absent: its short names would spare
    a real base64 token ending in ``/pw`` or ``-key``."""
    lowered = _ascii_lower(key)
    return _is_reserved_suffix(
        lowered, ("authorization",) + _OAUTH_KEY_NAMES, word_boundary=True
    ) or _is_reserved_suffix(
        lowered,
        _AUTH_HEADER_NAMES + _COOKIE_HEADER_NAMES + _API_KEY_HEADER_NAMES,
        word_boundary=False,
    )


def _is_escaped_whitespace_at(text: str, pos: int) -> bool:
    """Whether ``pos`` opens a literal escaped whitespace spelling (``\\n``,
    ``\\r``, ``\\t``), the way a flattened repr or JSON dump carries a line
    break or a tab. Only those three letters count, never a general
    backslash."""
    return pos + 1 < len(text) and text[pos] == "\\" and text[pos + 1] in "nrt"


def _is_bare_bearer_colon_terminator(text: str, end: int) -> bool:
    """Whether a direct ``:`` at ``end`` closes the phrase: end of text, Python
    whitespace, or a literal escaped whitespace spelling follows it. A colon
    inside token material (``host:8080``, ``https://``, ``user:pass``,
    ``key:"val"``) belongs to the value and stays rejected."""
    after = end + 1
    if after >= len(text):
        return True
    return text[after].isspace() or _is_escaped_whitespace_at(text, after)


def _is_bare_bearer_post_quote_boundary(
    text: str,
    after_quote: int,
    close_quote: _QuoteFrame,
    frame_matches: bool,
) -> bool:
    """Whether the text just past a closing quote ends the value cleanly: end
    of text, Python whitespace, or a non-quote structural closer. Inside a
    frame that matches the quote the scheme opened, a punctuation delimiter, a
    literal escaped whitespace spelling, and the enclosing outer quote
    (``'"Bearer token"'``, ``"\\"Bearer token\\""``) are clean ends too. The
    frame gate is what keeps an unframed challenge parameter
    (``WWW-Authenticate: Bearer realm="#1"``) intact."""
    if after_quote >= len(text):
        return True
    c = text[after_quote]
    if c.isspace() or c in ",;)]}>":
        return True
    if not frame_matches:
        return False
    if c in "!?#&|" or _is_escaped_whitespace_at(text, after_quote):
        return True
    escaped, quote = close_quote
    if escaped:
        return c in "\"'"
    return c == ("'" if quote == '"' else '"')


def _bare_bearer_value(text: str, pos: int) -> tuple[int, int] | None:
    """The value span of a token-shaped bare `Bearer <token>` at `pos`, or
    `None`.

    `auth_headers` spares short and digit-free bare values on purpose, so
    prose survives there; this opt-in rule trades some of that specificity
    back for the token shapes downstream telemetry scrubbers see, and the
    trade is disclosed: a sentence-initial `Bearer non-transferable` masks,
    while lowercase prose (`bearer status-secret`) and a plain single word
    (`Bearer secretword`) do not.
    """
    return _bare_bearer_shaped_value(text, pos, strict=False)


def _bare_bearer_strict_value(text: str, pos: int) -> tuple[int, int] | None:
    """The `bare_bearer_strict` value span at `pos`: every boundary, guard,
    and frame rule of `_bare_bearer_value`, with only the token-shape
    predicate widened to a length floor plus one alphanumeric byte."""
    return _bare_bearer_shaped_value(text, pos, strict=True)


def _bare_bearer_shaped_value(
    text: str, pos: int, *, strict: bool
) -> tuple[int, int] | None:
    if pos > 0 and text[pos - 1] in _ASCII_WORD_CHARS:
        return None
    head = _BARE_BEARER_HEAD_RE.match(text, pos)
    if head is None:
        return None
    start = head.end()
    if _is_pem_private_key_header_at(text, start):
        return None
    run = _BARE_BEARER_TOKEN_RE.match(text, start)
    if run is None:
        return None
    pad_start = run.end()
    mid_token_pem_end: int | None = None
    marker = text.find("-----BEGIN ", start + 1, pad_start + 1)
    while marker != -1:
        if (
            text[marker - 1] not in _ASCII_WORD_CHARS
            and text[marker - 1] != "-"
            and _is_pem_private_key_header_at(text, marker)
        ):
            mid_token_pem_end = marker - 1
            break
        marker = text.find("-----BEGIN ", marker + 1, pad_start + 1)
    end = pad_start
    while end < len(text) and text[end] == "=":
        end += 1
    pad_len = end - pad_start
    # Padding ends the unpadded b64token walk before a PEM separator. Recognize
    # that separator here as well, then validate the clamped credential below.
    if (
        mid_token_pem_end is None
        and end < len(text)
        and text[end] in "+.~/"
        and _is_pem_private_key_header_at(text, end + 1)
    ):
        mid_token_pem_end = end
    # The right boundary: a quote starting here is a candidate frame, judged by
    # the guards below; a direct `:` is a phrase terminator only when it really
    # closes the phrase and the run is not itself a `key:` anchor; anything
    # else must be a clean end.
    quote_at_end = _quote_frame_at(text, end)
    colon_ends_phrase = (
        end < len(text)
        and text[end] == ":"
        and _is_bare_bearer_colon_terminator(text, end)
        and (pad_len > 0 or not _is_bare_bearer_reserved_colon_key(text[start:pad_start]))
    )
    if (
        mid_token_pem_end is None
        and quote_at_end is None
        and not colon_ends_phrase
        and end < len(text)
        and not (
            text[end] in _BARE_BEARER_RIGHT_BOUNDARY
            or text[end].isspace()
            or _is_escaped_whitespace_at(text, end)
        )
    ):
        return None
    # Guard 1: a spaced or quoted `=`/`:` after the run marks a key/header frame
    # the token must not overwrite. A direct delimiter at `end` is the boundary
    # rule's call, never this guard's.
    after_hspace = _skip_hspace(text, end)
    after_opt_quote = _skip_hspace(text, _skip_quote_frame(text, after_hspace))
    if after_opt_quote > end and after_opt_quote < len(text) and text[after_opt_quote] in "=:":
        return None
    # Guard 2: a reserved `=`-anchored credential key followed by a value keeps
    # its anchor, so `LOG_RULES_DEFAULT`'s scrubs stay scrubbed.
    if (
        pad_len > 0
        and _is_bare_bearer_reserved_eq_key(text[start:pad_start])
        and after_hspace < len(text)
        and not text[after_hspace].isspace()
        and text[after_hspace] != "&"
    ):
        return None
    if quote_at_end is not None:
        # Guard 3: a closing quote must end at a clean boundary; a matching
        # opening frame also accepts its enclosing outer quote.
        close_quote, quote_len = quote_at_end
        escaped, _ = close_quote
        if pad_len > 0 or escaped:
            after_quote = end + quote_len
            open_frame = _quote_frame_before(text, pos)
            frame_matches = open_frame is not None and open_frame[0] == close_quote
            if not _is_bare_bearer_post_quote_boundary(
                text, after_quote, close_quote, frame_matches
            ):
                return None
            # An unframed value whose leading space is content
            # (`WWW-Authenticate: Bearer realm=" admin"`) is a KV pair.
            if (
                pad_len > 0
                and not frame_matches
                and after_quote < len(text)
                and text[after_quote] in " \t"
            ):
                rhs = _skip_hspace(text, after_quote)
                if rhs < len(text) and text[rhs] not in "\r\n,;)]}>":
                    return None
    elif (
        # Guard 4: a spaced quote after the `=` is a spaced assignment
        # (`Bearer realm= "admin"`), not a quoted token.
        pad_len == 1
        and end < len(text)
        and text[end] in " \t"
        and _quote_frame_at(text, after_hspace) is not None
    ):
        return None
    token_end = mid_token_pem_end if mid_token_pem_end is not None else end
    token = text[start:token_end]
    if strict:
        # The strict shape: the length floor plus one alphanumeric byte catches
        # uniform credentials while sparing a punctuation-only run, and a
        # second `Bearer` is the inner token's scheme, not the credential.
        return (
            (start, token_end)
            if len(token) >= _BARE_BEARER_MIN_STRONG_BYTES
            and any(_is_ascii_alnum(c) for c in token)
            and not _is_nested_bare_bearer_scheme(text, token, token_end)
            else None
        )
    if not any(_is_ascii_letter(c) for c in token):
        return None
    tail = token[1:]
    strong = len(token) >= _BARE_BEARER_MIN_STRONG_BYTES and (
        any(_is_ascii_digit(c) for c in token)
        or any(c in _BARE_BEARER_STRONG_PUNCT for c in token)
        or (
            any("a" <= c <= "z" for c in tail)
            and any("A" <= c <= "Z" for c in tail)
        )
    )
    hyphenated = (
        len(token) >= _BARE_BEARER_MIN_HYPHENATED_BYTES
        and text[pos] == "B"
        and any(
            token[i] == "-"
            and _is_ascii_alnum(token[i - 1])
            and _is_ascii_alnum(token[i + 1])
            for i in range(1, len(token) - 1)
        )
    )
    return (start, token_end) if strong or hyphenated else None


def _is_nested_bare_bearer_scheme(text: str, token: str, end: int) -> bool:
    """Whether a run that ended at `end` is a second `Bearer` scheme
    introducing its own credential (`Bearer Bearer <token|***>`), which the
    strict lane must let the inner scan mask rather than masking the scheme
    word."""
    if _ascii_lower(token) != "bearer":
        return False
    after = _skip_hspace(text, end)
    if after == end:
        return False
    if text.startswith("***", after):
        return True
    return after < len(text) and text[after] in _BARE_BEARER_TOKEN_BODY


def _auth_word_left_boundary_ok(text: str, name_start: int) -> bool:
    """The historical `Authorization:` word-byte left boundary: rejects ASCII
    word characters while keeping `-` admitted (preserving
    `Proxy-Authorization:` and `X-Authorization:` suffix matches) and
    recognizing repr/JSON-escaped line breaks and tabs (`\\n`, `\\r`, `\\t`
    with odd backslash parity) in flattened dumps."""
    if name_start == 0:
        return True
    prev = text[name_start - 1]
    if prev not in _ASCII_WORD_CHARS:
        return True
    return prev in "nrt" and _has_odd_preceding_backslashes_since(text, name_start - 1)


def _legacy_is_auth_value_char(ch: str) -> bool:
    return not (ch.isspace() or ch in ",;\"'\\")


def _legacy_value_end(text: str, start: int) -> tuple[int, int] | None:
    end = start
    while end < len(text) and _legacy_is_auth_value_char(text[end]):
        end += 1
    return (start, end) if end > start else None


def _legacy_value_is_frame_only(value: str) -> bool:
    return bool(value) and all(ch in ")]}>&:" for ch in value)


def _legacy_auth_header_frame(
    text: str,
    pos: int,
    check_boundary: bool = True,
) -> tuple[str, int, int] | None:
    """Parse one owner-valid legacy auth-header frame at `pos`: the single
    source of truth shared by `_auth_headers_value` and both nested
    empty-header walks. Three mutually disjoint arms: `Authorization:` behind
    the historical word-byte boundary, `proxy_authorization:` behind the
    shared header-name boundary, and any shared auth name behind `=` behind
    the shared header-name boundary."""
    m = _AUTH_HEADER_FRAME_RE.match(text, pos)
    if m is None:
        return None
    if m.group("framed") is not None:
        if check_boundary and not _auth_word_left_boundary_ok(text, pos):
            return None
        delimiter = ":"
    else:
        if check_boundary and not _header_left_boundary_ok(text, pos):
            return None
        delimiter = m.group("delimiter")
        if (
            delimiter == ":"
            and _ascii_lower(m.group("named_name")) != "proxy_authorization"
        ):
            return None
    value_quote = m.group("value_quote")
    raw = m.start("value_quote") if value_quote is not None else m.end()
    if (
        delimiter == "="
        and m.group("named_key_quote") is None
        and pos > 0
        and text[pos - 1] in "?&"
    ):
        raw = _skip_uri_query_leading_space(text, raw)
    return delimiter, raw, _skip_quote_frame(text, raw)


def _legacy_auth_header_scheme_parts(
    text: str,
    pos: int,
    check_boundary: bool = True,
) -> tuple[str, int] | None:
    """The delimiter and credential value start of one legacy auth-header
    scheme frame, without validating the credential value's first byte."""
    parsed = _legacy_auth_header_frame(text, pos, check_boundary)
    if parsed is None:
        return None
    delimiter, _raw, frame_start = parsed
    scheme = _LEGACY_AUTH_SCHEME_RE.match(text, frame_start)
    if scheme is None or scheme.end() >= len(text) or text[scheme.end()] not in " \t":
        return None
    return delimiter, _skip_hspace(text, scheme.end())


def _legacy_empty_known_scheme_header_at(
    text: str,
    pos: int,
    memo: _AnchorScanMemo,
) -> bool:
    parsed = _legacy_auth_header_scheme_parts(text, pos)
    if parsed is None:
        return False
    _delimiter, start = parsed
    if start >= len(text) or text[start] in "\r\n":
        return True
    quote_frame = _auth_param_quote_frame(text, start)
    if quote_frame is not None:
        frame, open_len = quote_frame
        return _is_strict_known_scheme_quote_empty(
            text, start + open_len, frame, start, False, _ANCHORS_NONE, memo
        )
    return text[start] in ")]}>" and (
        _frame_run_content_start(
            text, start, True, False, _ANCHORS_NONE, memo, None
        )
        is None
    )


def _legacy_chain_header_value_start(
    text: str,
    pos: int,
) -> int | None:
    """The value start of one legacy auth-header frame in the nested
    empty-header chain walk."""
    parsed = _legacy_auth_header_scheme_parts(text, pos)
    return None if parsed is None else parsed[1]


def _auth_header_scheme_suffix_start(
    text: str, region_start: int, region_end: int
) -> int | None:
    """Start of an `AUTH_HEADER_SCHEMES` word ending at `region_end` inside
    `text[region_start:region_end]`, or `None`."""
    for scheme in _AUTH_HEADER_SCHEMES_LOWER:
        scheme_start = region_end - len(scheme)
        if scheme_start < region_start:
            continue
        if re.fullmatch(
            re.escape(scheme), text[scheme_start:region_end], re.IGNORECASE
        ) is None:
            continue
        if scheme_start == region_start or _is_auth_word_boundary_at(
            text, scheme_start, region_start
        ):
            return scheme_start
    return None


def _punctuated_nested_scheme_start(
    text: str, region_start: int, region_end: int, query_field: bool
) -> int | None:
    """Start of a punctuated nested known-scheme word ending at `region_end`
    when horizontal whitespace follows it, or `None`."""
    separated = (
        region_end < len(text) and text[region_end] in " \t"
    ) or _literal_whitespace_escape_end(text, region_end) is not None
    if not separated:
        return None
    if query_field and "&" in text[region_start:region_end]:
        return None
    scheme_start = _auth_header_scheme_suffix_start(text, region_start, region_end)
    if scheme_start is None or scheme_start <= region_start:
        return None
    return scheme_start


def _legacy_quoted_content_is_empty_header_chain(
    text: str,
    pos: int,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether `text[pos:]` opens a chain of nested legacy known-scheme
    headers (optionally through leading nested scheme words or quote frames)
    that ends in an empty credential."""
    n = len(text)
    at = pos
    while True:
        if at >= n or text[at] in "\r\n":
            return True
        skipped = at
        while skipped < n and text[skipped] in " \t\x0b\x0c\x1c\x1d\x1e\x1f,;:&)]}>\"'\\*":
            skipped += 1
        if skipped > at:
            at = skipped
            continue
        value = _legacy_chain_header_value_start(text, at)
        if value is not None:
            if value >= n or text[value] in "\r\n":
                return True
            qf = _auth_param_quote_frame(text, value)
            if qf is not None:
                frame, open_len = qf
                if _is_strict_known_scheme_quote_empty(
                    text, value + open_len, frame, value, False, _ANCHORS_NONE, memo
                ):
                    return True
                at = value + open_len
                continue
            if text[value] in ")]}>" and (
                _frame_run_content_start(
                    text, value, True, False, _ANCHORS_NONE, memo, None
                )
                is None
            ):
                return True
            if value <= at:
                return False
            at = value
            continue
        scheme = _LEGACY_AUTH_SCHEME_RE.match(text, at)
        if (
            scheme is None
            or scheme.end() >= n
            or text[scheme.end()] not in " \t"
        ):
            return False
        next_pos = _skip_hspace(text, scheme.end())
        if next_pos <= at:
            return False
        at = next_pos


def _legacy_span_is_structural_only(slice: str) -> bool:
    """Whether a candidate fragment is only record punctuation, whitespace,
    quotes, backslashes, or redaction stars, with no credential material."""
    return all(ch.isspace() or ch in ",;:&)]}>\"'\\*" for ch in slice)


def _legacy_accept_span(
    text: str,
    start: int,
    end: int,
    memo: _AnchorScanMemo,
) -> tuple[int, int] | None:
    if end <= start:
        return None
    if _legacy_span_is_structural_only(
        text[start:end]
    ) and _legacy_quoted_content_is_empty_header_chain(text, end, memo):
        return None
    return (start, end)


def _legacy_fail_closed_end(
    text: str,
    scan_from: int,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> int:
    if _legacy_empty_known_scheme_header_at(text, scan_from, memo):
        return scan_from
    return _strict_value_end_scan(
        text,
        scan_from,
        _STRICT_COMMA_LEGACY_OWS_LIST,
        query_field,
        anchors,
        memo,
        None,
        None,
    )


def _legacy_quoted_fail_closed_end(
    text: str,
    start: int,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> int:
    end = _legacy_fail_closed_end(text, start, query_field, anchors, memo)
    if end != start:
        return end
    from_pos = start
    while (
        from_pos < len(text)
        and text[from_pos] in "\"'\\"
        and not _is_json_outer_quote_closer(text, from_pos, memo.quote_closer)
    ):
        from_pos += 1
    if from_pos > start:
        return _legacy_fail_closed_end(text, from_pos, query_field, anchors, memo)
    return end


def _legacy_bare_token_ends_cleanly(
    text: str,
    start: int,
    query_field: bool,
    stop_at_amp: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> bool:
    if start >= len(text) or text[start] in " \t\r\n,;\"'\\)]}>&":
        return False
    span = _legacy_value_end(text, start)
    if span is None:
        return False
    run_start, run_end = span
    end = _anchor_prefix_end(text, run_start, run_end, anchors, query_field, memo)
    if end is None:
        return False
    clamped = end < run_end
    if stop_at_amp:
        amp = text.find("&", run_start, end)
        if amp != -1:
            end = amp
    return (
        clamped
        or end < run_end
        or _is_auth_value_tail_boundary(
            text,
            end,
            _BARE_KIND_FLATTENED_EQ if query_field else _BARE_KIND_COLON,
            anchors,
            memo,
        )
    )


def _legacy_auth_value_span(
    text: str,
    start: int,
    query_field: bool,
    stop_at_amp: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> tuple[int, int] | None:
    if _legacy_quoted_content_is_empty_header_chain(
        text, start, memo
    ) or (
        text.startswith("***", start)
        and _legacy_quoted_content_is_empty_header_chain(text, start + 3, memo)
    ):
        return None
    current = start
    nested_scheme_end: int | None = None
    while True:
        qf = _auth_param_quote_frame(text, current)
        if qf is not None:
            frame, open_len = qf
            value = current + open_len
            if _legacy_quoted_content_is_empty_header_chain(text, value, memo):
                return (start, nested_scheme_end) if nested_scheme_end is not None else None
            if _is_strict_known_scheme_quote_empty(
                text, value, frame, start, query_field, anchors, memo
            ):
                return (start, nested_scheme_end) if nested_scheme_end is not None else None
            kind, _ = frame
            outcome, pos = _scan_auth_quote_closer(
                text, value, kind, frame[1], query_field, memo.quote_closer
            )
            if outcome == "closed":
                closer_end = pos + _auth_frame_closer_len(kind)
                if _is_strict_known_scheme_quoted_tail_boundary(
                    text,
                    closer_end,
                    _bare_kind_from_query_field(query_field),
                    anchors,
                    memo,
                ) or _is_frame_json_outer_quote_closer(
                    text, closer_end, kind, frame[1], memo.quote_closer
                ):
                    return (start, closer_end) if start < closer_end else None
                end = _legacy_quoted_fail_closed_end(
                    text, closer_end, query_field, anchors, memo
                )
                return (start, end) if start < end else None
            if outcome == "malformed" and _is_frame_json_outer_quote_closer(
                text, pos, kind, frame[1], memo.quote_closer
            ):
                return (start, pos) if start < pos else None
            content = _frame_run_content_start(
                text, value, True, query_field, anchors, memo, None
            )
            if content is None:
                content = value
            if _legacy_quoted_content_is_empty_header_chain(text, content, memo):
                return (start, nested_scheme_end) if nested_scheme_end is not None else None
            end = _legacy_quoted_fail_closed_end(
                text, content, query_field, anchors, memo
            )
            return _legacy_accept_span(text, start, end, memo)
        span = _legacy_value_end(text, current)
        if span is None:
            end = _legacy_fail_closed_end(text, current, query_field, anchors, memo)
            return _legacy_accept_span(text, start, end, memo)
        run_start, run_end = span
        end = _anchor_prefix_end(text, run_start, run_end, anchors, query_field, memo)
        if end is None:
            return None
        clamped = end < run_end
        if stop_at_amp:
            amp = text.find("&", run_start, end)
            if amp != -1:
                end = amp
        if clamped or end < run_end:
            return _legacy_accept_span(text, start, end, memo)
        if end < len(text) and text[end] in " \t":
            scheme_start = _auth_header_scheme_suffix_start(text, current, end)
            if scheme_start is not None and scheme_start > current:
                failed_end = _legacy_fail_closed_end(
                    text, scheme_start, query_field, anchors, memo
                )
                return _legacy_accept_span(text, start, failed_end, memo)
        if (
            end < len(text)
            and text[end] in " \t"
            and _ascii_lower(text[current:end]) in ("bearer", "token", "basic")
        ):
            nxt = _skip_hspace(text, end)
            if nxt < len(text) and text[nxt] not in "\r\n":
                clean_empty_frame = (
                    text[nxt] in ")]}>&"
                    and _frame_run_content_start(
                        text, nxt, True, query_field, anchors, memo, None
                    )
                    is None
                )
                if not clean_empty_frame and not _legacy_bare_token_ends_cleanly(
                    text, nxt, query_field, stop_at_amp, anchors, memo
                ):
                    nested_scheme_end = end
                    current = nxt
                    continue
        if _legacy_value_is_frame_only(text[current:end]):
            content = _frame_run_content_start(
                text, current, True, query_field, anchors, memo, None
            )
            if content is not None:
                if _legacy_quoted_content_is_empty_header_chain(text, content, memo):
                    return None
                end = _legacy_quoted_fail_closed_end(
                    text, content, query_field, anchors, memo
                )
                return _legacy_accept_span(text, start, end, memo)
        if _is_auth_value_tail_boundary(
            text,
            end,
            _BARE_KIND_FLATTENED_EQ if query_field else _BARE_KIND_COLON,
            anchors,
            memo,
        ):
            return _legacy_accept_span(text, start, end, memo)
        end = _legacy_quoted_fail_closed_end(text, end, query_field, anchors, memo)
        return _legacy_accept_span(text, start, end, memo)


def _auth_headers_value(
    text: str,
    pos: int,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> tuple[int, int] | None:
    """The value span of the framed/named `auth_headers` arms at `pos`, or
    `None`: the framed `Authorization:` arm masks behind its word-byte (plus
    escaped-separator) boundary (the header name identifies the credential),
    and the named arm needs the shared header-name left boundary.

    The candidate value is clamped before every active owner's anchor (and any
    valid PEM private-key header) so the owning lane masks the following
    secret instead. A named bare `=`-delimited value is one field of a
    flattened `key=value` dump, so it stops at `&` (the next field's
    separator); a quoted value keeps an interior `&`, and the `:` frame runs to
    the end of the line. Malformed closer/quote-led tails and a scheme-less
    empty quote with glued content fail closed, while genuine empty frames and
    ordinary single-token trailing prose stay untouched."""
    m = _AUTH_HEADER_FRAME_RE.match(text, pos)
    if m is None:
        return None
    if m.group("framed") is not None:
        if not _auth_word_left_boundary_ok(text, pos):
            return None
        delimiter = ":"
        key_had_closing_quote = m.group("framed_key_quote") is not None
    else:
        if not _header_left_boundary_ok(text, pos):
            return None
        delimiter = m.group("delimiter")
        # Only the underscore spelling is new behind `:`. The other names
        # join the historical lane solely behind `=`.
        if (
            delimiter == ":"
            and _ascii_lower(m.group("named_name")) != "proxy_authorization"
        ):
            return None
        key_had_closing_quote = m.group("named_key_quote") is not None
    value_quote = m.group("value_quote")
    raw = m.start("value_quote") if value_quote is not None else m.end()
    if delimiter == "=" and not key_had_closing_quote and pos > 0 and text[pos - 1] in "?&":
        raw = _skip_uri_query_leading_space(text, raw)
    value_is_quoted = (
        value_quote is not None
        or _wrapper_quote_frame(text, pos, key_had_closing_quote) is not None
    )
    query_field = delimiter == "="
    frame_start = _skip_quote_frame(text, raw)
    scheme = _LEGACY_AUTH_SCHEME_RE.match(text, frame_start)
    if scheme is not None and scheme.end() < len(text) and text[scheme.end()] in " \t":
        start = _skip_hspace(text, scheme.end())
        if _is_pem_private_key_header_at(text, start):
            return None
        return _legacy_auth_value_span(
            text,
            start,
            query_field,
            query_field and not value_is_quoted,
            anchors,
            memo,
        )
    qf_open = _auth_param_quote_frame(text, raw)
    if qf_open is None:
        return None
    frame, open_len = qf_open
    after_open = raw + open_len
    qf_close = _auth_param_quote_frame(text, after_open)
    if qf_close is None or qf_close[0] != frame:
        return None
    if _is_strict_known_scheme_quote_empty(
        text, after_open, frame, raw, query_field, anchors, memo
    ):
        return None
    closer_end = after_open + qf_close[1]
    end = _legacy_quoted_fail_closed_end(
        text, closer_end, query_field, anchors, memo
    )
    return (raw, end) if raw < end else None


def _bare_scheme_value(
    text: str,
    pos: int,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> tuple[int, int] | None:
    """The standalone `<scheme> <value>` credential span at `pos`, or `None`:
    without a header frame nothing distinguishes a credential from prose, so
    the unclamped token must clear `_BARE_AUTH_MIN_VALUE_BYTES` UTF-8 bytes and
    carry an ASCII digit; an active anchor then clamps the span."""
    if pos > 0 and text[pos - 1] in _ASCII_WORD_CHARS:
        return None
    m = _BARE_SCHEME_RE.match(text, pos)
    if m is None:
        return None
    start, raw_end = m.span("value")
    value = text[start:raw_end]
    if len(value.encode("utf-8")) < _BARE_AUTH_MIN_VALUE_BYTES or not any(
        _is_ascii_digit(c) for c in value
    ):
        return None
    end = _anchor_prefix_end(text, start, raw_end, anchors, False, memo)
    if end is None:
        return None
    if end < raw_end:
        return _checked_auth_span(text, (start, end))
    if _is_auth_value_tail_boundary(
        text, end, _BARE_KIND_COLON, anchors, memo
    ):
        return _checked_auth_span(text, (start, end))
    end = _legacy_quoted_fail_closed_end(text, end, False, anchors, memo)
    return _checked_auth_span(text, (start, end))


def _auth_bearer_spans(
    text: str,
    span_at: Callable[[str, int], tuple[int, int] | None],
) -> list[tuple[int, int]]:
    """Collect sorted, non-overlapping value spans for one auth/Bearer grammar.

    A rejected candidate is NOT consumed — the scan resumes one character past
    its start, so a scheme inside its value still answers at its own position.
    """
    spans: list[tuple[int, int]] = []
    pos = 0
    while (head := _AUTH_BEARER_HEADS_RE.search(text, pos)) is not None:
        start = head.start()
        span = span_at(text, start)
        if span is None:
            pos = start + 1
            continue
        spans.append(span)
        pos = span[1]
    return _except_correlation_tokens(text, spans)


#: The known HTTP authentication scheme table consulted by every auth-header
#: lane for membership and prefix recognition, including default
#: `auth_headers` ambiguity decisions, and used by `auth_headers_extended`
#: and `auth_headers_strict` as the known-scheme set that selects their
#: per-scheme value grammar: the fourteen IANA HTTP Authentication Schemes
#: (RFC 9110 §16.4.1) plus five non-IANA de facto schemes. ASCII
#: case-insensitive and longest-first, with no per-scheme parser: the value
#: grammar is structural for every entry. Published (not
#: private) because it is the oracle's mirror of the Rust
#: `AUTH_HEADER_SCHEMES` table, which a parity test compares name for name.
AUTH_HEADER_SCHEMES: tuple[str, ...] = (
    "AWS4-HMAC-SHA256",
    "SCRAM-SHA-256",
    "PrivateToken",
    "SCRAM-SHA-1",
    "Concealed",
    "Negotiate",
    "Bearer",
    "Digest",
    "ApiKey",
    "Mutual",
    "OAuth",
    "Basic",
    "Token",
    "vapid",
    "DPoP",
    "GNAP",
    "HOBA",
    "NTLM",
    "Hawk",
)
_AUTH_HEADER_SCHEMES_LOWER: tuple[str, ...] = tuple(
    _ascii_lower(name) for name in AUTH_HEADER_SCHEMES
)

#: The two HTTP cookie header names `cookie_headers` frames (shared with the
#: strict bare scanner's colon-anchor boundary).
_COOKIE_HEADER_NAMES: tuple[str, ...] = ("set-cookie", "cookie")

#: The six header names `api_key_headers` frames, longest first so
#: `x-goog-api-key` is not claimed by `api-key`. They carry a bare credential
#: with no scheme at all, so every value uses the strict lane's scheme-less
#: grammar with comma-OWS list continuation in bare frames.
_API_KEY_HEADER_NAMES: tuple[str, ...] = (
    "x-goog-api-key",
    "x_goog_api_key",
    "x-api-key",
    "x_api_key",
    "api-key",
    "api_key",
)

#: Lowercased anchor name sets owned by this module: auth-header names and
#: API-key names always fail closed on non-empty values, while cookie headers
#: and OAuth keys require their owning lane's value-start acceptance predicate.
_AUTH_HEADER_ANCHORS: frozenset[str] = frozenset(
    _ascii_lower(name) for name in _AUTH_HEADER_NAMES
)
_API_KEY_ANCHORS: frozenset[str] = frozenset(
    _ascii_lower(name) for name in _API_KEY_HEADER_NAMES
)
_STRICT_COOKIE_HEADER_NAMES: frozenset[str] = frozenset(
    _ascii_lower(name) for name in _COOKIE_HEADER_NAMES
)
_STRICT_OAUTH_KEY_NAMES: frozenset[str] = frozenset(
    _ascii_lower(name) for name in _OAUTH_KEY_NAMES
)
_MAX_STRICT_ANCHOR_LEN: int = max(
    len(name)
    for name in (
        _AUTH_HEADER_ANCHORS
        | _API_KEY_ANCHORS
        | _STRICT_COOKIE_HEADER_NAMES
        | _STRICT_OAUTH_KEY_NAMES
    )
)


#: The record boundaries a preserved (`***` or correlation token) value keeps.
_STRICT_VALUE_BOUNDARY: frozenset[str] = frozenset("&,;)]}>")
_STRICT_RECORD_TAIL: frozenset[str] = frozenset("&")
_STRICT_FIELD_NAME: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"
)

#: Character sets for the extended header lane. `_HEADER_LEFT_BLOCKED` is the
#: header-name left boundary (word bytes plus `-`); the token and
#: `#auth-param` classes mirror the scanner's own stops.
_HEADER_LEFT_BLOCKED: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
)
_AUTH_EXT_TOKEN_STOPS: frozenset[str] = frozenset(",;\"'\\]})>")
_AUTH_PARAM_VALUE_STOPS: frozenset[str] = frozenset(",=\"'\\]})>")

#: The shortest scheme-less opaque token the lane masks, and the `token68`
#: body class plus its `=*` padding.
_OPAQUE_AUTH_MIN_BYTES = 16
_TOKEN68_BODY: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~+/-"
)


def _starts_with_ascii_ci(text: str, at: int, needle_lower: str) -> bool:
    """ASCII case-insensitive prefix test at `at` (the extended lane's table
    spelling; an exotic Unicode fold is not a scheme letter here)."""
    end = at + len(needle_lower)
    return end <= len(text) and _ascii_lower(text[at:end]) == needle_lower


def _header_left_boundary_ok(text: str, name_start: int) -> bool:
    """The header-name left boundary: rejects ASCII word bytes and `-`, while
    recognizing repr/JSON-escaped line breaks and tabs (`\\n`, `\\r`, `\\t` with
    odd backslash parity) as header boundaries in flattened HTTP dumps."""
    if name_start == 0:
        return True
    prev = text[name_start - 1]
    if prev not in _HEADER_LEFT_BLOCKED:
        return True
    return prev in "nrt" and _has_odd_preceding_backslashes_since(text, name_start - 1)


def _auth_frame_closer_len(kind: str) -> int:
    """The length of a value frame's closer marker: three for a double
    escaped `\\\\\"`/`\\\\'`, two for an escaped `\\\"`/`\\'`, one for a plain
    `\"`/`'`."""
    if kind == "double_escaped_quoted":
        return 3
    return 2 if kind == "escaped_quoted" else 1


def _is_non_anchor_logfmt_field_at(text: str, pos: int) -> bool:
    """Whether `pos` opens a plain nonempty logfmt `name=value` field that is
    not a reserved anchor spelling. Reserved anchors shadow generic logfmt
    even when inactive or rejected."""
    return (
        _classify_anchor_at(text, pos) is None
        and _is_strict_nonempty_eq_field_at(text, pos)
    )


def _is_complete_following_quoted_key_at_quote_frame(
    text: str,
    key_pos: int,
    query_field: bool,
    following_key_plain_only: bool,
    memo: _QuoteCloserMemo,
) -> bool:
    frame = _quote_frame_at(text, key_pos)
    if frame is None:
        return False
    (escaped, _), length = frame
    if following_key_plain_only and escaped:
        return False
    if memo.in_following_key_lookahead:
        return _following_quoted_key_value_start(text, key_pos + length) is not None
    return _is_complete_following_quoted_key(
        text, key_pos + length, query_field, memo
    )


def _is_json_enclosing_quote_tail(text: str, at: int, quote: str) -> bool:
    """Whether `at` is an enclosing quote followed by a structural tail, so it
    closes a completed inner container rather than opening another string."""
    n = len(text)
    return (
        at < n
        and text[at] == quote
        and (at + 1 >= n or text[at + 1] in "\r\n}]), \t")
    )


def _is_json_any_quote_tail(text: str, at: int) -> bool:
    """Whether `at` is any quote followed by a structural tail, for a validated
    complete JSON element (either quote spelling is a clean continuation)."""
    return _is_json_enclosing_quote_tail(text, at, '"') or _is_json_enclosing_quote_tail(
        text, at, "'"
    )


def _is_json_element_boundary(text: str, at: int) -> bool:
    """Whether `at` begins a clean continuation after a complete JSON
    element: end of text/line, a closing bracket run at a clean tail, a comma
    sibling, or the enclosing repr quote that itself closes at a structural boundary."""
    n = len(text)
    nxt = _skip_hspace(text, at)
    if nxt >= n or text[nxt] in "\r\n,":
        return True
    if text[nxt] in "]})":
        k = nxt
        while k < n and text[k] in "]})":
            k += 1
        after = _skip_hspace(text, k)
        if after >= n or text[after] in "\r\n,":
            return True
        return text[after] in "\"'" and _is_json_any_quote_tail(text, after)
    if text[nxt] in "\"'":
        return _is_json_any_quote_tail(text, nxt)
    return False


def _json_quoted_element_end(
    text: str,
    pos: int,
    query_field: bool,
    following_key_plain_only: bool,
    memo: _QuoteCloserMemo,
) -> int | None:
    frame = _quote_frame_at(text, pos)
    if frame is None:
        return None
    (escaped, quote), length = frame
    if following_key_plain_only and escaped:
        return None
    kind = "escaped_quoted" if escaped else "quoted"
    previous = memo.in_following_key_lookahead
    memo.in_following_key_lookahead = True
    closer = memo.find(text, pos + length, kind, quote, query_field)
    memo.in_following_key_lookahead = previous
    if closer is None:
        return None
    if not _json_string_content_is_valid(text, pos + length, closer, quote):
        return None
    return closer + _auth_frame_closer_len(kind)


def _is_json_value_at(
    text: str,
    pos: int,
    query_field: bool,
    following_key_plain_only: bool,
    memo: _QuoteCloserMemo,
) -> bool:
    n = len(text)
    if pos >= n:
        return False
    ch = text[pos]
    if ch == "{":
        nxt = _skip_hspace(text, pos + 1)
        if nxt < n and text[nxt] == "}":
            return _is_json_element_boundary(text, nxt + 1)
        if _is_complete_following_quoted_key_at_quote_frame(
            text, nxt, query_field, following_key_plain_only, memo
        ):
            return True
        end = _strict_json_value_end(
            text, pos, query_field, following_key_plain_only, memo
        )
        return end is not None and _is_json_element_boundary(text, end)
    if ch in "\"'\\":
        end = _json_quoted_element_end(
            text, pos, query_field, following_key_plain_only, memo
        )
        return end is not None and _is_json_element_boundary(text, end)
    for literal in ("true", "false", "null"):
        if text.startswith(literal, pos):
            return _is_json_element_boundary(text, pos + len(literal))
    end = _json_number_end(text, pos)
    return end is not None and _is_json_element_boundary(text, end)


def _is_following_json_sibling(
    text: str,
    pos: int,
    query_field: bool,
    following_key_plain_only: bool,
    memo: _QuoteCloserMemo,
    strict_tail: bool = False,
) -> bool:
    """Whether `pos` (after a `,`) opens any valid JSON sibling: a quoted
    object key, a quoted string, object, boolean/`null`, RFC 8259 number, or
    an array nesting any of those (iteratively)."""
    n = len(text)
    if pos >= n:
        return False
    if strict_tail:
        return _is_strict_json_sibling_sequence(
            text, pos, query_field, following_key_plain_only, "representation", memo
        )
    if _is_complete_following_quoted_key_at_quote_frame(
        text, pos, query_field, following_key_plain_only, memo
    ):
        return True
    if text[pos] == "[":
        i = pos
        while i < n and text[i] == "[":
            i = _skip_hspace(text, i + 1)
        if i < n and text[i] == "]":
            k = i
            while k < n and text[k] == "]":
                k += 1
            return _is_json_element_boundary(text, k)
        return _is_json_value_at(
            text, i, query_field, following_key_plain_only, memo
        )
    return _is_json_value_at(
        text, pos, query_field, following_key_plain_only, memo
    )


def _classify_even_quote_suffix(
    text: str,
    quote_pos: int,
    quote: str,
    query_field: bool,
    memo: _QuoteCloserMemo,
) -> str:
    return _classify_even_quote_suffix_impl(
        text, quote_pos, quote, query_field, False, False, False, False, memo
    )


def _classify_escaped_even_quote_suffix(
    text: str,
    quote_pos: int,
    quote: str,
    query_field: bool,
    memo: _QuoteCloserMemo,
) -> str:
    """Suffix classifier for an escaped-quote frame nesting a JSON string
    inside an outer JSON string, where a same-spelling quote may enclose it
    after a closing bracket."""
    return _classify_even_quote_suffix_impl(
        text, quote_pos, quote, query_field, False, True, False, False, memo
    )


def _classify_even_quote_suffix_with_following_key(
    text: str,
    quote_pos: int,
    quote: str,
    query_field: bool,
    following_key_plain_only: bool,
    memo: _QuoteCloserMemo,
) -> str:
    return _classify_even_quote_suffix_impl(
        text, quote_pos, quote, query_field, following_key_plain_only, False, True, False, memo
    )


def _classify_cookie_bare_even_quote_suffix(
    text: str,
    quote_pos: int,
    quote: str,
    memo: _QuoteCloserMemo,
) -> str:
    """Suffix classifier for a bare cookie value: non-closing suffixes are
    credential content, never deferred to a later plain quote."""
    return _classify_even_quote_suffix_impl(
        text, quote_pos, quote, False, False, False, False, True, memo
    )


def _is_oauth_json_sibling(
    text: str,
    pos: int,
    query_field: bool,
    following_key_plain_only: bool,
    memo: _QuoteCloserMemo,
) -> bool:
    """Validate scalar/object sequences without admitting bare key/value text."""
    structural = (
        text.startswith("{", pos)
        or (
            following_key_plain_only
            and text.startswith(("[", "\"", "'", "\\"), pos)
        )
        or any(text.startswith(literal, pos) for literal in ("true", "false", "null"))
        or _json_number_end(text, pos) is not None
    )
    if not structural:
        return _is_following_json_sibling(
            text, pos, query_field, following_key_plain_only, memo
        )
    return _is_strict_json_sibling_sequence(
        text, pos, query_field, False, "plain", memo
    )


def _classify_even_quote_suffix_impl(
    text: str,
    quote_pos: int,
    quote: str,
    query_field: bool,
    following_key_plain_only: bool,
    allow_same_enclosing_quote: bool,
    strict_structural_tail: bool,
    deny_defer_safe: bool,
    memo: _QuoteCloserMemo,
) -> str:
    """Classify a quote after an even backslash run: `close`, `defer_safe`,
    or `content`.

    `deny_defer_safe` maps every non-closing suffix to `content`."""
    non_close_decision = "content" if deny_defer_safe else "defer_safe"
    n = len(text)
    after = quote_pos + 1
    if after >= n or text[after] in "\r\n":
        return "close"
    ch = text[after]
    if ch == ",":
        nxt = _skip_hspace(text, after + 1)
        sibling = (
            _is_complete_following_quoted_key_at_quote_frame(
                text, nxt, query_field, following_key_plain_only, memo
            )
            if memo.object_value_tail_only
            else (
                _is_oauth_json_sibling(
                    text, nxt, query_field, following_key_plain_only, memo
                )
                if strict_structural_tail
                else _is_following_json_sibling(
                    text, nxt, query_field, following_key_plain_only, memo
                )
            )
        )
        if sibling:
            return "close"
        if (
            nxt >= n
            or text[nxt] in "\r\n"
            or _is_non_anchor_logfmt_field_at(text, nxt)
        ):
            return non_close_decision
        return "content"
    if ch in "}])":
        k = after
        while k < n and text[k] in "}])":
            k += 1
        nxt = _skip_hspace(text, k)
        if nxt >= n or text[nxt] in "\r\n":
            return "close"
        other_quote = "'" if quote == '"' else '"'
        if _is_json_enclosing_quote_tail(text, nxt, other_quote) or (
            allow_same_enclosing_quote
            and ch in "}]"
            and _is_json_enclosing_quote_tail(text, nxt, quote)
        ):
            return "close"
        if nxt < n and text[nxt] == ",":
            nxt2 = _skip_hspace(text, nxt + 1)
            sibling = (
                _is_oauth_json_sibling(
                    text, nxt2, query_field, following_key_plain_only, memo
                )
                if strict_structural_tail
                else _is_following_json_sibling(
                    text, nxt2, query_field, following_key_plain_only, memo
                )
            )
            if sibling:
                return "close"
        if _is_non_anchor_logfmt_field_at(text, nxt):
            return non_close_decision
        return "content"
    if ch in ">;":
        nxt = _skip_hspace(text, after + 1)
        if (
            nxt >= n
            or text[nxt] in "\r\n"
            or _is_non_anchor_logfmt_field_at(text, nxt)
        ):
            return non_close_decision
        return "content"
    if ch == "&":
        # In a query field the `&` ends the value, but the quote before it may
        # be a repr-escaped inner quote rather than the container closer.
        # Defer until a later plain quote proves it was content; at EOL/EOF an
        # undecided quote still closes the container.
        if (
            query_field
            or after + 1 >= n
            or text[after + 1] in "\r\n"
            or _is_non_anchor_logfmt_field_at(text, after + 1)
        ):
            return non_close_decision
        return "content"
    if ch in " \t":
        nxt = _skip_hspace(text, after)
        if (
            nxt >= n
            or text[nxt] in "\r\n"
            or _is_non_anchor_logfmt_field_at(text, nxt)
        ):
            return non_close_decision
        return "content"
    return "content"


def _is_frame_json_outer_quote_closer(
    text: str,
    quote_pos: int,
    kind: str,
    quote: str,
    memo: _QuoteCloserMemo,
) -> bool:
    """Whether the quote at `quote_pos` closes an enclosing JSON/repr outer
    string around a value frame. Escaped and double-escaped frames delegate
    directly; a plain quoted frame only delegates when the other quote kind
    closes the wrapper, so a same-quote desynchronization still fails closed
    while genuine cross-quote nesting survives."""
    if kind in ("escaped_quoted", "double_escaped_quoted"):
        return _is_json_outer_quote_closer(text, quote_pos, memo)
    if kind == "quoted":
        return (
            quote_pos < len(text)
            and text[quote_pos] in "\"'"
            and text[quote_pos] != quote
            and _is_json_outer_quote_closer(text, quote_pos, memo)
        )
    return False


def _is_json_outer_quote_closer(
    text: str, quote_pos: int, memo: _QuoteCloserMemo
) -> bool:
    """Whether the plain quote at `quote_pos` closes an outer JSON string
    whose tail is a closing bracket run or a complete sibling key."""
    n = len(text)
    if quote_pos >= n or text[quote_pos] not in "\"'":
        return False
    quote = text[quote_pos]
    after = quote_pos + 1
    if after >= n:
        return False
    ch = text[after]
    if ch == ",":
        nxt = _skip_hspace(text, after + 1)
        return _is_following_json_sibling(text, nxt, False, False, memo)
    if ch in "}])":
        k = after
        while k < n and text[k] in "}])":
            k += 1
        nxt = _skip_hspace(text, k)
        if nxt >= n or text[nxt] in "\r\n":
            return True
        other_quote = "'" if quote == '"' else '"'
        if _is_json_enclosing_quote_tail(text, nxt, other_quote):
            return True
        if nxt < n and text[nxt] == ",":
            nxt2 = _skip_hspace(text, nxt + 1)
            if _is_following_json_sibling(text, nxt2, False, False, memo):
                return True
        return False
    return False


def _scan_header_container_closer(
    text: str,
    start: int,
    quote: str,
    query_field: bool,
    memo: _QuoteCloserMemo,
) -> tuple[str, int]:
    n = len(text)
    i = start
    deferred_safe: int | None = None
    while i < n:
        ch = text[i]
        if ch in "\r\n":
            if deferred_safe is not None:
                return ("closed", deferred_safe)
            return ("unclosed", i)
        if ch == quote:
            return ("closed", i)
        if ch == "\\":
            run_start = i
            while i < n and text[i] == "\\":
                i += 1
            slashes = i - run_start
            if i >= n or text[i] != quote:
                continue
            quote_pos = i
            if slashes % 2 == 1:
                i = quote_pos + 1
                continue
            decision = _classify_even_quote_suffix(
                text, quote_pos, quote, query_field, memo
            )
            if decision == "close":
                return ("closed", quote_pos)
            if decision == "defer_safe":
                deferred_safe = quote_pos
            i = quote_pos + 1
            continue
        i += 1
    if deferred_safe is not None:
        return ("closed", deferred_safe)
    return ("unclosed", n)


def _scan_auth_quote_closer(
    text: str,
    start: int,
    kind: str,
    quote: str,
    query_field: bool,
    memo: _QuoteCloserMemo,
) -> tuple[str, int]:
    """Scan forward from `start` for a quoted frame's closer on the current
    line without performing an eager line-end scan on malformed escaped quotes.

    Returns `("closed", pos)`, `("unclosed", eol)`, or `("malformed", pos)`."""
    n = len(text)
    if kind in ("quoted", "wrapper_quoted"):
        return _scan_header_container_closer(text, start, quote, query_field, memo)
    i = start
    if kind == "double_escaped_quoted":
        while i < n:
            if text[i] in "\r\n":
                return ("unclosed", i)
            if text[i] == quote:
                return ("malformed", i)
            if text[i] != "\\":
                i += 1
                continue
            run_start = i
            while i < n and text[i] == "\\":
                i += 1
            slashes = i - run_start
            if i >= n or text[i] != quote:
                continue
            quote_pos = i
            rem = slashes % 8
            if rem == 2:
                return ("closed", quote_pos - 2)
            if rem == 6:
                i = quote_pos + 1
                continue
            if slashes % 2 == 0 and _classify_even_quote_suffix(
                text, quote_pos, quote, query_field, memo
            ) == "close":
                return ("malformed", quote_pos)
            i = quote_pos + 1
        return ("unclosed", n)
    # escaped_quoted
    while i < n:
        if text[i] in "\r\n":
            return ("unclosed", i)
        if text[i] == quote:
            return ("malformed", i)
        if text[i] != "\\":
            i += 1
            continue
        run_start = i
        while i < n and text[i] == "\\":
            i += 1
        slashes = i - run_start
        if i >= n or text[i] != quote:
            continue
        quote_pos = i
        rem = slashes % 4
        if rem == 1:
            if slashes == 1 or _classify_escaped_even_quote_suffix(
                text, quote_pos, quote, query_field, memo
            ) != "content":
                return ("closed", quote_pos - 1)
            i = quote_pos + 1
        elif rem == 3:
            i = quote_pos + 1
        else:
            if _classify_even_quote_suffix(
                text, quote_pos, quote, query_field, memo
            ) == "close":
                return ("malformed", quote_pos)
            i = quote_pos + 1
    return ("unclosed", n)


def _find_auth_quote_closer(
    text: str,
    start: int,
    kind: str,
    quote: str,
    query_field: bool,
    memo: _QuoteCloserMemo,
) -> int | None:
    """Closer offset for a quoted frame when it closes cleanly on the current
    line, or `None` when unclosed or malformed."""
    outcome, pos = _scan_auth_quote_closer(
        text, start, kind, quote, query_field, memo
    )
    return pos if outcome == "closed" else None


class _QuoteCloserMemo:
    """Cache-free differential oracle counterpart to the Rust quote-closer
    memo: only the semantic lookahead flags are kept, so a cache bug in the
    live scanner cannot hide behind the same cache here."""

    def __init__(self) -> None:
        self.in_following_key_lookahead = False
        self.object_value_tail_only = False

    def next_plain_quote_before_eol(
        self, text: str, start: int, quote: str
    ) -> int | None:
        i = start
        while i < len(text):
            ch = text[i]
            if ch in "\r\n":
                return None
            if ch == quote and (i == 0 or text[i - 1] != "\\"):
                return i
            i += 1
        return None

    def find(
        self,
        text: str,
        start: int,
        kind: str,
        quote: str,
        query_field: bool,
    ) -> int | None:
        return _find_auth_quote_closer(text, start, kind, quote, query_field, self)


class _AnchorScanMemo:
    """Oracle counterpart to the Rust `AnchorScanMemo`. Besides the
    quote-closer semantic flags and the owner-probe/legacy-companion/landing
    flags, it intentionally mirrors `serialized_wrapper_arities` (keyed by
    header frame start) so wrapper arity provenance matches the live scanner.
    Every other span query is answered by rescans rather than a memoized span
    cache, so live-scanner cache bugs cannot pass parity silently."""

    def __init__(self) -> None:
        self.quote_closer = _QuoteCloserMemo()
        self.anchor_probe_stop = False
        self.landing_quote_rejected = False
        self.legacy_auth_companion = False
        self.serialized_wrapper_arities: dict[int, int] = {}


def _auth_quote_closer(
    text: str,
    start: int,
    kind: str,
    quote: str,
    query_field: bool,
    memo: _QuoteCloserMemo,
) -> tuple[int, bool]:
    """Where a quoted value frame starting just past its opening marker
    closes: `(closer position, True)`, or `(line/record end, False)` when the
    closer never arrives (the fail-closed answer every caller masks or
    truncates at). Nothing here scans past a real newline."""
    outcome, pos = _scan_auth_quote_closer(
        text, start, kind, quote, query_field, memo
    )
    if outcome == "closed":
        return (pos, True)
    if outcome == "unclosed":
        return (pos, False)
    n = len(text)
    end = pos
    while end < n and text[end] not in "\r\n":
        end += 1
    return (end, False)


def _auth_value_frame_end(
    text: str,
    start: int,
    kind: str,
    quote: str,
    query_field: bool,
    memo: _QuoteCloserMemo,
) -> int:
    """The exclusive end of the region a value frame may mask: the closer of a
    quoted frame, or the end of the line/record when the closer never arrives
    (fail closed). `bare` has no closer and never reaches this walk; its
    callers bound themselves with the line and the token classes, so a
    rejected prefix costs no more than its own bytes."""
    if kind == "bare":
        return len(text)
    if kind in ("quoted", "wrapper_quoted"):
        return _scan_header_container_closer(
            text, start, quote, query_field, memo
        )[1]
    return _auth_quote_closer(text, start, kind, quote, query_field, memo)[0]


def _auth_frame_closes_at(text: str, pos: int, kind: str, quote: str) -> bool:
    """Whether a quoted value frame closes immediately at `pos`: at EOF, a real
    newline, a plain quote for `quoted`/`wrapper_quoted`, a single-backslash
    escaped quote for `escaped_quoted`, or a double-escaped quote for
    `double_escaped_quoted`. Used by the opaque branch to verify in O(1) that
    its token fills the entire frame without scanning ahead on rejected
    candidates."""
    if pos >= len(text) or text[pos] in "\r\n":
        return True
    if kind in ("quoted", "wrapper_quoted"):
        return text[pos] == quote
    if kind == "escaped_quoted":
        return text[pos] == "\\" and pos + 1 < len(text) and text[pos + 1] == quote
    if kind == "double_escaped_quoted":
        return (
            text[pos] == "\\"
            and pos + 1 < len(text)
            and text[pos + 1] == "\\"
            and pos + 2 < len(text)
            and text[pos + 2] == quote
        )
    return False


def _auth_bare_fail_closed_end(
    text: str, start: int, stop_at_amp: bool = False
) -> int:
    """The fail-closed end of a bare header value from `start`: stops at the
    next real `\\r`/`\\n`, an unescaped literal `\\r`/`\\n` separator, or EOF.
    When `stop_at_amp` is True (a bare `=`-delimited flattened query field), an
    unquoted `&` also ends the field while `&` inside a quoted `#auth-param`
    stays inside the value."""
    n = len(text)
    i = start
    memo = _QuoteCloserMemo()
    while i < n:
        quote_frame = _auth_param_quote_frame(text, i)
        if quote_frame is not None:
            (kind, quote), open_len = quote_frame
            if stop_at_amp or kind == "double_escaped_quoted":
                outcome, pos = _scan_auth_quote_closer(
                    text, i + open_len, kind, quote, stop_at_amp, memo
                )
                if outcome == "closed":
                    i = pos + _auth_frame_closer_len(kind)
                    continue
                if (
                    outcome == "malformed"
                    and kind == "double_escaped_quoted"
                    and _is_json_outer_quote_closer(text, pos, memo)
                ):
                    return pos
                if outcome == "malformed":
                    end = pos
                    while end < n and text[end] not in "\r\n":
                        end += 1
                    return end
                return pos
        ch = text[i]
        if ch in "\r\n":
            return i
        if stop_at_amp and ch == "&":
            return i
        if ch == "\\":
            if i + 1 < n and text[i + 1] in "nr":
                return i
            if i + 1 < n and text[i + 1] == "\\":
                i += 2
                continue
        i += 1
    return n


def _is_auth_param_quoted_tail_boundary(text: str, i: int) -> bool:
    """Whether the character at `i` cleanly follows a closed quoted
    `#auth-param` value. Anything else glued directly to the closing quote
    marks quote desynchronization and fails closed."""
    if i >= len(text):
        return True
    ch = text[i]
    if ch.isspace() or ch in ",;&)]}>\"'":
        return True
    if ch == "\\":
        return i + 1 < len(text) and text[i + 1] in "nr\"'"
    return False


def _classify_auth_param_start(text: str, i: int) -> tuple[str, int]:
    """Classify whether a bare value starting at `i` opens a structural
    `#auth-param` (`token [ \\t]* = [ \\t]* ( token / quoted-string )`), a
    malformed `#auth-param` whose value is missing or invalid, or a single
    token. Uses the exact same quote-frame and `_AUTH_PARAM_VALUE_STOPS` /
    `isspace` classification as `_auth_param_list_end` so detector and parser
    never disagree, while keeping `token68` padding shapes (`Basic abc==`,
    `Basic dXNlcjpwYXNz=)`) in the single-token branch."""
    n = len(text)
    if i >= n or not _is_ascii_alnum(text[i]):
        return ("not_param", i)
    i += 1
    while i < n and (_is_ascii_alnum(text[i]) or text[i] in "_.-"):
        i += 1
    i = _skip_hspace(text, i)
    if i >= n or text[i] != "=":
        return ("not_param", i)
    i = _skip_hspace(text, i + 1)
    if _auth_param_quote_frame(text, i) is not None:
        return ("valid", i)
    if i >= n:
        return ("not_param", i)
    ch = text[i]
    if not ch.isspace() and ch not in _AUTH_PARAM_VALUE_STOPS and ch != ";":
        return ("valid", i)
    if ch in "=;)]}>\r\n":
        return ("not_param", i)
    return ("malformed", i)


def _auth_param_quote_frame(text: str, i: int) -> tuple[tuple[str, str], int] | None:
    """The value frame a `#auth-param` value opens with at `i`, and the length
    of that opening marker: a literal quote (`quoted`), an escaped quote
    (`escaped_quoted`), or a double-escaped quote (`double_escaped_quoted`),
    or `None` for an unquoted token value. Shared by
    `_classify_auth_param_start` and `_auth_param_list_end` so detector and
    parser agree on the shape."""
    if i >= len(text):
        return None
    if text[i] in "\"'":
        return (("quoted", text[i]), 1)
    if text[i] == "\\":
        if (
            i + 2 < len(text)
            and text[i + 1] == "\\"
            and text[i + 2] in "\"'"
        ):
            return (("double_escaped_quoted", text[i + 2]), 3)
        if i + 1 < len(text) and text[i + 1] in "\"'":
            return (("escaped_quoted", text[i + 1]), 2)
    return None


def _auth_param_list_end_detailed(
    text: str,
    start: int,
    stop_at_amp: bool,
    memo: _QuoteCloserMemo,
) -> tuple[int, bool]:
    """The end of the comma/`&`-chained `#auth-param` list at `start`, plus
    whether the list carried a separator or quoted parameter value, or a
    fail-closed malformed/colliding parameter value. Any non-parameter or
    malformed element after `,` or `&` fails closed to the bare line/record
    boundary."""
    n = len(text)
    i = start
    last_value_end = start
    after_comma = False
    saw_comma_or_quote = False
    last_value_was_quoted = False
    while True:
        if i >= n or not _is_ascii_alnum(text[i]):
            return (
                _auth_bare_fail_closed_end(text, i, stop_at_amp)
                if after_comma
                else last_value_end,
                saw_comma_or_quote,
            )
        i += 1
        while i < n and (_is_ascii_alnum(text[i]) or text[i] in "_.-"):
            i += 1
        while i < n and text[i] in " \t":
            i += 1
        if i >= n or text[i] != "=":
            return (
                _auth_bare_fail_closed_end(text, i, stop_at_amp)
                if after_comma
                else last_value_end,
                saw_comma_or_quote,
            )
        i += 1
        while i < n and text[i] in " \t":
            i += 1
        if i >= n:
            return (
                _auth_bare_fail_closed_end(text, i, stop_at_amp)
                if after_comma
                else last_value_end,
                saw_comma_or_quote,
            )
        # The value frame must be consumed here, because the structural
        # detector accepts the escaped shape too: stopping on its backslash
        # would mask the parameter name and leave the value.
        quote_frame = _auth_param_quote_frame(text, i)
        if quote_frame is not None:
            last_value_was_quoted = True
            saw_comma_or_quote = True
            (kind, quote), open_len = quote_frame
            outcome, pos = _scan_auth_quote_closer(
                text, i + open_len, kind, quote, stop_at_amp, memo
            )
            if outcome == "closed":
                i = pos + _auth_frame_closer_len(kind)
                if not _is_auth_param_quoted_tail_boundary(text, i):
                    return (_auth_bare_fail_closed_end(text, i, stop_at_amp), True)
            elif (
                outcome == "malformed"
                and kind == "double_escaped_quoted"
                and _is_json_outer_quote_closer(text, pos, memo)
            ):
                return (pos, True)
            else:
                if outcome == "malformed":
                    end = pos
                    while end < n and text[end] not in "\r\n":
                        end += 1
                    return (end, True)
                return (pos, True)  # unclosed value: fail closed at the line end
        else:
            last_value_was_quoted = False
            value_start = i
            while i < n and (
                not text[i].isspace()
                and text[i] not in _AUTH_PARAM_VALUE_STOPS
                and text[i] != "&"
            ):
                i += 1
            if i == value_start or (i < n and text[i] == "="):
                return (_auth_bare_fail_closed_end(text, i, stop_at_amp), True)
        last_value_end = i
        after = i
        while after < n and text[after] in " \t":
            after += 1
        if after < n and text[after] == ",":
            after += 1
            while after < n and text[after] in " \t":
                after += 1
            if after < n and text[after] not in "\r\n":
                i = after
                after_comma = True
                saw_comma_or_quote = True
                continue
        elif not stop_at_amp and after < n and text[after] == "&":
            separator = after
            after += 1
            while after < n and text[after] in " \t":
                after += 1
            if after < n and text[after] not in "\r\n":
                i = after
                after_comma = True
                saw_comma_or_quote = True
                continue
            if not last_value_was_quoted and i == separator:
                last_value_end = separator + 1
        break
    return (last_value_end, saw_comma_or_quote)


def _auth_param_list_end(
    text: str, start: int, stop_at_amp: bool, memo: _QuoteCloserMemo
) -> int:
    """The end of the comma/`&`-chained `#auth-param` list at `start`."""
    return _auth_param_list_end_detailed(text, start, stop_at_amp, memo)[0]


def _is_opaque_auth_credential(token: str) -> bool:
    """Whether a scheme-less token is credential-shaped: an ASCII letter plus
    at least one credential tell. Dropping the leading character is what spares
    2-word PascalCase enums such as `PermissionDenied`/`InvalidSignature`."""
    if not any(_is_ascii_letter(ch) for ch in token):
        return False
    tail = token[1:]
    return (
        any(_is_ascii_digit(ch) for ch in token)
        or any(ch in "_.+/=~" for ch in token)
        or (
            sum(1 for ch in tail if "A" <= ch <= "Z") >= 2
            and sum(1 for ch in tail if "a" <= ch <= "z") >= 2
        )
        or any(
            token[i] == "-"
            and _is_ascii_alnum(token[i - 1])
            and _is_ascii_alnum(token[i + 1])
            for i in range(1, len(token) - 1)
        )
    )


def _opaque_auth_token(text: str, value_start: int) -> tuple[int, int] | None:
    """The scheme-less `token68` run at `value_start`, or `None` when it is
    absent, shorter than `_OPAQUE_AUTH_MIN_BYTES`, or carries no credential
    tell. The cheap half of the opaque branch: it never looks past the run."""
    n = len(text)
    i = value_start
    while i < n and text[i] in _TOKEN68_BODY:
        i += 1
    if i == value_start:
        return None
    while i < n and text[i] == "=":
        i += 1
    token = text[value_start:i]
    if len(token) < _OPAQUE_AUTH_MIN_BYTES or not _is_opaque_auth_credential(token):
        return None
    return (value_start, i)


def _checked_auth_span(text: str, span: tuple[int, int]) -> tuple[int, int] | None:
    """Drop a span that is empty or that would re-mask the already-masked
    `***`, which is what makes the lane a one-round value fixed point."""
    if span[0] >= span[1] or text[span[0] : span[1]] == "***":
        return None
    return span


def _checked_uncovered_auth_span(
    text: str, start: int, end: int
) -> tuple[int, int] | None:
    """A fail-closed uncovered suffix chunk with leading separators and
    whitespace left outside the masked span."""
    while start < end:
        ch = text[start]
        if ch.isspace() or ch in ",;:&)]}>?=":
            start += 1
        else:
            break
    return _checked_auth_span(text, (start, end))


def _known_scheme_credential(
    text: str,
    scheme_end: int,
    value_start: int,
    frame_start: int,
    frame: tuple[str, str],
    bare_kind: str,
    memo: _AnchorScanMemo,
    *,
    strict_bare: bool = False,
    anchors: _PreservedAnchors = _ANCHORS_NONE,
    reclassified_wrapper: _QuoteFrame | None = None,
    enclosing_wrapper: _QuoteFrame | None = None,
) -> tuple[int, int] | None:
    """The known-scheme arm shared by `auth_headers_extended` and
    `auth_headers_strict`: the scheme is matched and followed by horizontal
    whitespace at `scheme_end`. A bare value is the comma-separated
    `#auth-param` list, one single token (extended), or
    `_strict_known_scheme_bare_value` (strict); a quoted frame masks whole up
    to its closer. A header with no value is not a mask."""
    query_field = _bare_query_field(bare_kind)
    kind, quote = frame
    start = _skip_known_scheme_credential_start(text, scheme_end)
    if start >= len(text) or text[start] in "\r\n" or _is_pem_private_key_header_at(text, start):
        return None
    if kind == "bare":
        stop_at_amp = query_field
        if strict_bare:
            candidate = _classify_anchor_at(text, start)
            if candidate is not None:
                if _is_delegable_anchor_at(
                    text, candidate, anchors, stop_at_amp, memo
                ):
                    return None
                end = _strict_known_scheme_bare_fail_closed_end(
                    text, start, stop_at_amp, anchors, memo
                )
                return _checked_auth_span(text, (start, end))
        else:
            candidate = _classify_anchor_at(text, start)
            if candidate is not None and _is_delegable_anchor_at(
                text, candidate, anchors, stop_at_amp, memo
            ):
                return None
        param_kind, param_pos = _classify_auth_param_start(text, start)
        if param_kind == "valid":
            return _checked_auth_span(
                text,
                (
                    start,
                    _auth_param_list_end(
                        text, start, stop_at_amp, memo.quote_closer
                    ),
                ),
            )
        if param_kind == "malformed":
            return _checked_auth_span(
                text, (start, _auth_bare_fail_closed_end(text, param_pos, stop_at_amp))
            )
        if strict_bare:
            return _strict_known_scheme_bare_value(
                text,
                start,
                frame_start,
                bare_kind,
                anchors,
                memo,
                wrapper=reclassified_wrapper or enclosing_wrapper,
            )
        return _single_token_known_scheme_bare_value(
            text, start, frame_start, bare_kind, anchors, memo
        )
    outcome, pos = _scan_auth_quote_closer(
        text, start, kind, quote, query_field, memo.quote_closer
    )
    if strict_bare:
        if kind in ("wrapper_quoted", "escaped_quoted") and outcome == "closed" and pos == start:
            if not _is_clean_wrapper_empty_closer_tail(
                text,
                start + _auth_frame_closer_len(kind),
                frame_start,
                (kind, quote),
                query_field,
                anchors,
                memo,
            ) and _leading_known_scheme_end(
                text, start + _auth_frame_closer_len(kind)
            ) is None:
                wrapper = (True, quote) if kind == "escaped_quoted" else (False, quote)
                span = _reclassified_empty_wrapper_anchor_span(
                    text, start, wrapper, frame_start, bare_kind, anchors, memo
                )
                if span is not None:
                    return span
                pair = _immediate_empty_quote_pair_at(text, start)
                if pair is not None and kind == "wrapper_quoted":
                    resolved = _strict_known_scheme_bare_value(
                        text,
                        start,
                        frame_start,
                        bare_kind,
                        anchors,
                        memo,
                        wrapper=wrapper,
                    )
                    if resolved is None:
                        return None
                    span_start, _ = resolved
                    limit = _wrapper_scan_limit(text, start)
                    clamp = _clamp_wrapper_quote_end(
                        text,
                        start,
                        limit,
                        wrapper,
                        frame_start,
                        bare_kind,
                        anchors,
                        memo,
                    )
                    return _checked_auth_span(
                        text, (span_start, limit if clamp is None else clamp)
                    )
                limit = _wrapper_scan_limit(text, start)
                clamp = _clamp_wrapper_quote_end(
                    text,
                    start,
                    limit,
                    wrapper,
                    frame_start,
                    bare_kind,
                    anchors,
                    memo,
                )
                return _checked_auth_span(
                    text, (start, limit if clamp is None else clamp)
                )
        glued = _strict_value_derived_glued_tail_span(
            text,
            value_start,
            kind,
            quote,
            outcome,
            pos,
            frame_start,
            bare_kind,
            anchors,
            memo,
            enclosing_wrapper=enclosing_wrapper,
        )
        if glued is not None:
            return glued
    if outcome == "closed" and pos == start:
        return None
    if kind in ("quoted", "wrapper_quoted"):
        frame_end = pos
    elif outcome == "malformed":
        frame_end = pos
        while frame_end < len(text) and text[frame_end] not in "\r\n":
            frame_end += 1
    else:
        frame_end = pos
    frame_end = _clamp_enclosing_wrapper_end(
        text,
        start,
        frame_start,
        frame,
        frame_end,
        bare_kind,
        anchors,
        memo,
        reclassified_wrapper or enclosing_wrapper,
    )
    if start >= frame_end:
        return None
    return _checked_auth_span(text, (start, frame_end))


def _known_scheme_quoted_frame_credential(
    text: str,
    start: int,
    cur: int,
    frame_start: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    *,
    wrapper: _QuoteFrame | None = None,
) -> tuple[bool, tuple[int, int] | None]:
    """Resolve a quote, escaped-quote, or double-escaped-quote credential
    frame at `cur` through the shared strict quoted grammar. Returns
    `(False, None)` when `cur` does not open one."""
    opened = _auth_param_quote_frame(text, cur)
    if opened is None:
        return False, None
    frame, open_len = opened
    return True, _strict_known_scheme_quoted(
        text,
        start,
        cur + open_len,
        frame,
        frame_start,
        bare_kind,
        anchors,
        memo,
        wrapper=wrapper,
    )


def _single_token_known_scheme_bare_value(
    text: str,
    start: int,
    frame_start: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> tuple[int, int] | None:
    """The `auth_headers_extended` bare non-parameter credential at `start`:
    one token, plus a punctuated nested known scheme that would otherwise
    leak the credential behind the single-token stop."""
    query_field = _bare_query_field(bare_kind)
    n = len(text)
    opened, quoted = _known_scheme_quoted_frame_credential(
        text, start, start, frame_start, bare_kind, anchors, memo
    )
    if opened:
        return quoted
    end = start
    while end < n and not text[end].isspace() and text[end] not in _AUTH_EXT_TOKEN_STOPS:
        end += 1
    token_end = start
    if end > start:
        clamped_end = _anchor_prefix_end(text, start, end, anchors, query_field, memo)
        if clamped_end is None:
            return None
        if clamped_end < end:
            return _checked_auth_span(text, (start, clamped_end))
        scheme_start = _punctuated_nested_scheme_start(text, start, end, query_field)
        if scheme_start is not None:
            return _checked_auth_span(
                text,
                (
                    start,
                    _strict_known_scheme_bare_fail_closed_end(
                        text,
                        scheme_start,
                        query_field,
                        anchors,
                        memo,
                        policy="none",
                    ),
                ),
            )
        token_end = end
    if token_end < n and text[token_end] == "\\":
        run_end = token_end
        while run_end < n and text[run_end] == "\\":
            run_end += 1
        if run_end < n and text[run_end] in "\"'":
            clean_outer_closer = (
                token_end > start
                and run_end == token_end + 1
                and _is_strict_outer_quote_closer(
                    text, run_end + 1, query_field, memo, anchors
                )
            )
            if not clean_outer_closer:
                return _checked_auth_span(
                    text,
                    (
                        start,
                        _strict_known_scheme_bare_fail_closed_end(
                            text,
                            token_end,
                            query_field,
                            anchors,
                            memo,
                            policy="none",
                        ),
                    ),
                )
    if query_field and "&" in text[start:token_end]:
        return _checked_auth_span(text, (start, token_end))
    if token_end > start and text[token_end - 1] == ":":
        verdict, _ = _classify_landing_tail(
            text,
            token_end - 1,
            bare_kind,
            anchors,
            "structural_landing",
            "credential_aware",
            memo,
        )
        if verdict == "reject":
            return _checked_auth_span(
                text,
                (
                    start,
                    _strict_known_scheme_bare_fail_closed_end(
                        text,
                        token_end - 1,
                        query_field,
                        anchors,
                        memo,
                        frame_start=frame_start,
                        bare_kind=bare_kind,
                        policy="structural_landing",
                    ),
                ),
            )
    if token_end < n and text[token_end] in _AUTH_EXT_TOKEN_STOPS:
        fail_end = _stop_punct_nested_scheme_fail_closed_end(
            text, start, token_end, bare_kind, query_field, anchors, memo
        )
        if fail_end is not None:
            return _checked_auth_span(text, (start, fail_end))
    return _checked_auth_span(text, (start, token_end))


def _stop_punct_nested_scheme_fail_closed_end(
    text: str,
    start: int,
    cursor: int,
    bare_kind: str,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> int | None:
    """Resolve a punctuated nested known scheme or an unclosed guarded quote
    behind a stop-punctuation run at `cursor`, or `None` to keep the original
    single-token span."""
    n = len(text)
    structural_landing = cursor < n and text[cursor] in ")]}>"
    policy = "structural_landing" if structural_landing else "none"
    at = cursor
    while at < n and text[at] in _AUTH_EXT_TOKEN_STOPS:
        while (
            at < n
            and text[at] in _AUTH_EXT_TOKEN_STOPS
            and _literal_whitespace_escape_end(text, at) is None
        ):
            at += 1
        at = _skip_auth_whitespace(text, at)
        if structural_landing and at < n and text[at] in "\"'":
            verdict, _ = _classify_landing_tail(
                text,
                at,
                bare_kind,
                anchors,
                "structural_landing",
                "credential_aware",
                memo,
            )
            if verdict == "reject":
                return _strict_known_scheme_bare_fail_closed_end(
                    text, at, query_field, anchors, memo, policy=policy
                )
        token_end = at
        while (
            token_end < n
            and not text[token_end].isspace()
            and text[token_end] not in _AUTH_EXT_TOKEN_STOPS
        ):
            token_end += 1
        if token_end == at:
            return None
        if query_field and "&" in text[at:token_end]:
            return None
        clamped_end = _anchor_prefix_end(
            text, at, token_end, anchors, query_field, memo
        )
        if clamped_end is None or clamped_end < token_end:
            return None
        scheme_start = _punctuated_nested_scheme_start(
            text, start, token_end, query_field
        )
        if scheme_start is not None:
            return _strict_known_scheme_bare_fail_closed_end(
                text, scheme_start, query_field, anchors, memo, policy=policy
            )
        if token_end >= n or text[token_end] not in _AUTH_EXT_TOKEN_STOPS:
            return None
        at = token_end
    return None


def _strict_known_scheme_bare_value(
    text: str,
    start: int,
    frame_start: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    *,
    wrapper: _QuoteFrame | None = None,
) -> tuple[int, int] | None:
    """The bare non-parameter credential after a known scheme, resolved at the
    RFC 9110 single-credential boundary so trailing log prose survives.

    A nested known scheme (`Bearer Token <value>`) is unwrapped with one
    monotonic cursor, so the whole credential from `start` masks as one value.
    The walk stops at end of line, a following header or PEM anchor, an
    `#auth-param` list (which then owns the span), or a byte that closes an
    enclosing frame or flattened field. The credential itself is one ordinary
    token, one quoted string closed at a clean tail boundary, or a closer-led
    run that fails closed to the record end. An exact `***` or correlation
    token is the already-redacted form and stays, as does the prose after a
    resolved credential."""
    query_field = _bare_query_field(bare_kind)
    # Bind this value's wrapper so every fail-closed exit clamps to it.
    module_fail_closed_end = _strict_known_bare_fail_closed_end_impl

    def _strict_known_scheme_bare_fail_closed_end(
        text_arg: str,
        scan_from: int,
        query_field_arg: bool,
        anchors_arg: _PreservedAnchors,
        memo_arg: _AnchorScanMemo,
        policy: str = "scheme_correlation",
    ) -> int:
        return module_fail_closed_end(
            text_arg,
            scan_from,
            query_field_arg,
            anchors_arg,
            memo_arg,
            frame_start=frame_start,
            wrapper=wrapper,
            bare_kind=bare_kind,
            policy=policy,
        )

    n = len(text)
    initial_cur = _skip_python_non_eol_space(text, start)
    cur = initial_cur
    if cur >= n or text[cur] in "\r\n":
        return None
    candidate = _classify_anchor_at(text, cur)
    if candidate is not None:
        if _is_delegable_anchor_at(text, candidate, anchors, query_field, memo):
            return None
        end = _strict_known_scheme_bare_fail_closed_end(
            text, cur, query_field, anchors, memo
        )
        return _checked_auth_span(text, (start, end))
    if _is_legacy_auth_header_anchor_at(text, cur):
        end = _strict_known_scheme_bare_fail_closed_end(
            text, cur, query_field, anchors, memo
        )
        return _checked_auth_span(text, (start, end))
    if _is_anchor_at(text, cur, anchors, query_field, memo):
        return None
    while True:
        separator = _known_scheme_separator(text, cur)
        if separator is None:
            break
        if _known_scheme_separator_has_line_break_escape(text, separator):
            break
        next_content = _skip_python_non_eol_space(text, separator[1])
        if next_content < n and text[next_content] not in "\r\n":
            nested = _classify_anchor_at(text, next_content)
            if nested is not None:
                if not _is_delegable_anchor_at(
                    text, nested, anchors, query_field, memo
                ):
                    end = _strict_known_scheme_bare_fail_closed_end(
                        text, next_content, query_field, anchors, memo
                    )
                    return _checked_auth_span(text, (start, end))
            elif _is_legacy_auth_header_anchor_at(text, next_content):
                end = _strict_known_scheme_bare_fail_closed_end(
                    text, next_content, query_field, anchors, memo
                )
                return _checked_auth_span(text, (start, end))
        if (
            next_content >= n
            or text[next_content] in "\r\n"
            or _is_anchor_at(text, next_content, anchors, query_field, memo)
            or _is_anchor_separator_at(
                text, next_content, anchors, query_field, memo
            )
            or _is_empty_outer_frame_at(
                text, next_content, frame_start, bare_kind, anchors, memo
            )
            or (
                text[next_content] == "\\"
                and (
                    text[next_content + 1 : next_content + 2] in ("", "n", "r")
                    or (
                        text[next_content + 1 : next_content + 2] == "t"
                        and _is_anchor_at(
                            text, next_content + 2, anchors, query_field, memo
                        )
                    )
                )
            )
        ):
            # The inner scheme word is the credential: the ordinary
            # single-token arm below masks it and the anchor or empty frame
            # that follows survives untouched.
            break
        param_kind, param_pos = _classify_auth_param_start(text, next_content)
        if param_kind == "valid":
            return _checked_auth_span(
                text,
                (
                    start,
                    _auth_param_list_end(
                        text, next_content, query_field, memo.quote_closer
                    ),
                ),
            )
        if param_kind == "malformed":
            return _checked_auth_span(
                text, (start, _auth_bare_fail_closed_end(text, param_pos, query_field))
            )
        cur = next_content
    opened, quoted = _known_scheme_quoted_frame_credential(
        text, start, cur, frame_start, bare_kind, anchors, memo, wrapper=wrapper
    )
    if opened:
        return quoted
    pair = _immediate_empty_quote_pair_at(text, cur)
    if _auth_param_quote_frame(text, cur) is None and pair is not None:
        frame, _, closer_end = pair
        context = _StrictFrameContext(
            frame_start=frame_start,
            role=_ROLE_INITIAL,
            comma_blocks_eq=False,
        )
        content = _strict_structural_empty_quote_content_start(
            text,
            closer_end,
            frame,
            query_field,
            anchors,
            memo,
            context,
        )
        if content is not None:
            fail_end = _strict_known_scheme_bare_fail_closed_end(
                text, content, query_field, anchors, memo
            )
            if wrapper is not None:
                limit = min(
                    fail_end, _wrapper_scan_limit(text, closer_end)
                )
                resolved = _clamp_wrapper_quote_end(
                    text,
                    closer_end,
                    limit,
                    wrapper,
                    frame_start,
                    bare_kind,
                    anchors,
                    memo,
                )
                end = fail_end if resolved is None else resolved
                return _checked_auth_span(text, (start, end))
            # The pair's frame describes its marker depth, not the enclosing
            # string. Clamp at an escaped outer closer without consuming it.
            _, quote = frame
            outcome, pos = _scan_auth_quote_closer(
                text, closer_end, "escaped_quoted", quote, query_field, memo.quote_closer
            )
            outer_end = None
            if outcome == "closed" and (
                _is_json_outer_quote_closer(text, pos + 1, memo.quote_closer)
                or _is_json_outer_quote_closer(text, pos + 2, memo.quote_closer)
            ):
                outer_end = pos
            elif outcome == "malformed" and _is_json_outer_quote_closer(
                text, pos, memo.quote_closer
            ):
                outer_end = pos
            end = fail_end if outer_end is None else min(fail_end, outer_end)
            return _checked_auth_span(text, (start, end))
    if cur < n and text[cur] == "\\":
        nxt = text[cur + 1] if cur + 1 < n else ""
        if nxt == "" or nxt in "nr":
            return None
        return _checked_auth_span(
            text,
            (
                start,
                _strict_known_scheme_bare_fail_closed_end(
                    text, cur, query_field, anchors, memo
                ),
            ),
        )
    if cur < n and text[cur] in "&)]}>":
        context = (
            _StrictFrameContext(
                frame_start=frame_start,
                role=_ROLE_INITIAL,
                comma_blocks_eq=False,
            )
            if cur == initial_cur
            else None
        )
        content = _strict_outer_frame_content_start(
            text, cur, query_field, anchors, memo, context
        )
        if content is None:
            return None
        qf = _auth_param_quote_frame(text, content)
        if qf is not None:
            frame, open_len = qf
            return _strict_known_scheme_quoted(
                text,
                start,
                content + open_len,
                frame,
                frame_start,
                bare_kind,
                anchors,
                memo,
                wrapper=wrapper,
            )
        end = _strict_known_scheme_bare_fail_closed_end(
            text, content, query_field, anchors, memo
        )
        return _checked_auth_span(text, (start, end))
    if cur >= n:
        return None
    if text.startswith("***", cur) and _is_anchor_at(
        text, cur + 3, anchors, query_field, memo
    ):
        return _checked_auth_span(text, (start, cur + 3))
    end = cur
    legacy_name_start: int | None = None
    legacy_name_separator: int | None = None
    while end < n:
        c = text[end]
        if (
            c.isspace()
            or c in _AUTH_EXT_TOKEN_STOPS
            or c == "&"
            or _is_anchor_separator_at(text, end, anchors, query_field, memo)
        ):
            break
        next_index = end + 1
        is_separator = (
            not (_is_ascii_alnum(c) or c == "_")
            and c not in "-'\"\\"
            if ord(c) < 0x80
            else True
        )
        if (
            is_separator
            and _is_reserved_anchor_shape_at(text, next_index)
            and not _is_following_header_anchor_boundary_at(
                text, next_index, anchors, query_field, memo
            )
        ):
            return _checked_auth_span(
                text,
                (
                    start,
                    _strict_known_scheme_bare_fail_closed_end(
                        text, end, query_field, anchors, memo
                    ),
                ),
            )
        if (
            c == "-"
            and legacy_name_start is not None
            and legacy_name_start < end
            and _legacy_auth_header_frame_at(text, end + 1, word_only=True)
        ):
            if anchors.auth_legacy:
                if legacy_name_start == cur + 3 and text.startswith("***", cur):
                    return _checked_auth_span(text, (start, cur + 3))
                anchor_start = (
                    legacy_name_separator
                    if legacy_name_separator is not None
                    else legacy_name_start
                )
                if anchor_start == cur:
                    return None
                return _checked_auth_span(text, (start, anchor_start))
            return _checked_auth_span(
                text,
                (
                    start,
                    _strict_known_scheme_bare_fail_closed_end(
                        text, end, query_field, anchors, memo
                    ),
                ),
            )
        if _is_ascii_alnum(c):
            if legacy_name_start is None:
                legacy_name_start = end
        elif c not in "_.-":
            legacy_name_start = None
            legacy_name_separator = end
        end += 1
    if end == cur:
        if cur == initial_cur and text[cur] in ",;":
            semicolon_query_guard = (
                text[cur] == ";"
                and not query_field
                and text[cur + 1 : cur + 2] == "&"
                and _is_strict_field_or_delegable_anchor_at(
                    text, cur + 2, anchors, query_field, memo
                )
            )
            if not semicolon_query_guard:
                context = _StrictFrameContext(
                    frame_start=frame_start,
                    role=_ROLE_INITIAL,
                    comma_blocks_eq=False,
                )
                content = _strict_outer_frame_content_start(
                    text, cur, query_field, anchors, memo, context
                )
                if content is None:
                    return None
                qf = _auth_param_quote_frame(text, content)
                if qf is not None:
                    frame, open_len = qf
                    return _strict_known_scheme_quoted(
                        text,
                        start,
                        content + open_len,
                        frame,
                        frame_start,
                        bare_kind,
                        anchors,
                        memo,
                        wrapper=wrapper,
                    )
                end = _strict_known_scheme_bare_fail_closed_end(
                    text, content, query_field, anchors, memo
                )
                return _checked_auth_span(text, (start, end))
        # `,` and `;` cannot open an RFC 9110 token, so a punctuation-led
        # remainder is malformed and fails closed to its strict terminator (a
        # following record tail or owned anchor still ends it there).
        return _checked_auth_span(
            text,
            (
                start,
                _strict_known_scheme_bare_fail_closed_end(
                    text, cur, query_field, anchors, memo
                ),
            ),
        )
    scheme_start = _punctuated_nested_scheme_start(text, cur, end, query_field)
    if scheme_start is not None:
        return _checked_auth_span(
            text,
            (
                start,
                _strict_known_scheme_bare_fail_closed_end(
                    text, scheme_start, query_field, anchors, memo
                ),
            ),
        )
    token_end = _correlation_token_end(text, cur)
    canonical_residual = (
        text.startswith("***", cur) and _is_strict_value_boundary(text, cur + 3)
    ) or (
        token_end is not None and _is_strict_value_boundary(text, token_end)
    )
    suffix_mode = "legacy_residual" if canonical_residual else "credential_aware"
    boundary_policy = (
        "inactive_reserved" if canonical_residual else "scheme_correlation"
    )
    legacy_companion_tail = (
        memo.legacy_auth_companion
        and not canonical_residual
        and (
            text[end : end + 1] in (" ", "\t")
            or _literal_whitespace_escape_end(text, end) is not None
        )
        and (
            (scheme_end := _leading_known_scheme_end(
                text, _skip_auth_whitespace(text, end)
            ))
            is not None
        )
        and _legacy_companion_scheme_at(
            text, _skip_auth_whitespace(text, end), scheme_end
        )
    )
    if legacy_companion_tail:
        guarded_prose_tail = False
    elif text[end : end + 1] in (",", ";"):
        guarded_prose_tail = _prose_tail_has_guarded_separator(
            text, end, bare_kind, anchors, suffix_mode, memo
        )
    elif text[end : end + 1].isspace():
        guarded_prose_tail = _prose_tail_has_guarded_separator(
            text,
            _skip_python_non_eol_space(text, end),
            bare_kind,
            anchors,
            suffix_mode,
            memo,
        )
    else:
        guarded_prose_tail = False
    final_end = (
        end
        if legacy_companion_tail
        or (
            _is_auth_value_tail_boundary(
                text, end, bare_kind, anchors, memo, boundary_policy
            )
            and not guarded_prose_tail
        )
        else _strict_known_scheme_bare_fail_closed_end(
            text,
            end + 1 if guarded_prose_tail and text[end : end + 1] == "," else end,
            query_field,
            anchors,
            memo,
            policy=boundary_policy,
        )
    )
    return _checked_auth_span(text, (start, final_end))


def _is_anchor_separator_at(
    text: str,
    i: int,
    anchors: _PreservedAnchors,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether `i` is an ASCII non-word, non-`-` separator (other than quotes
    and backslashes, which have their own framing rules) or a non-ASCII
    scalar immediately before an anchor enabled in `anchors`."""
    if i >= len(text):
        return False
    ch = text[i]
    if ord(ch) < 0x80:
        return (
            not (_is_ascii_alnum(ch) or ch == "_")
            and ch not in "-'\"\\"
            and _is_anchor_at(text, i + 1, anchors, query_field, memo)
        )
    return _is_anchor_at(text, i + 1, anchors, query_field, memo)


class _CleanTailWatermark:
    """A monotonic clean-tail endpoint shared across repeated value resumes."""

    __slots__ = ("until",)

    def __init__(self, until: int = 0) -> None:
        self.until = until


def _auth_fail_closed_end(
    text: str,
    scan_from: int,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    *,
    policy: str = "none",
) -> int:
    """The fail-closed end of a malformed bare auth value, shared by the
    strict and legacy single-token grammars."""
    n = len(text)
    bare_kind = _bare_kind_from_query_field(query_field)
    watermark = _CleanTailWatermark()
    end = _strict_value_end_scan(
        text,
        scan_from,
        _STRICT_COMMA_RECORD_TAIL,
        query_field,
        anchors,
        memo,
        None,
        None,
        watermark=watermark,
        policy=policy,
    )
    while end < n:
        ch = text[end]
        if ch == "&":
            clean_record_tail = _is_strict_record_tail(
                text, end + 1
            ) and not _tail_guard_rejects(
                text,
                _skip_python_non_eol_space(text, end + 1),
                bare_kind,
                anchors,
                _separator_tail_guard_policy(policy),
                memo,
            )
            if (
                query_field
                or clean_record_tail
                or _is_strict_field_or_delegable_anchor_at(
                    text, end + 1, anchors, query_field, memo
                )
            ):
                break
            end = _strict_value_end_scan(
                text,
                end + 1,
                _STRICT_COMMA_RECORD_TAIL,
                query_field,
                anchors,
                memo,
                None,
                None,
                watermark=watermark,
                policy=policy,
            )
            continue
        if ch in "\"'":
            if _is_strict_outer_quote_closer(
                text, end + 1, query_field, memo, anchors
            ):
                break
            resume = (
                _advance_frame_content_start(text, end, True, memo)
                if query_field
                else end + 1
            )
            if query_field and resume == end + 1:
                newline_positions = (
                    text.find("\r", resume),
                    text.find("\n", resume),
                )
                return min(
                    (pos for pos in newline_positions if pos >= 0),
                    default=len(text),
                )
            end = _strict_value_end_scan(
                text,
                resume,
                _STRICT_COMMA_RECORD_TAIL,
                query_field,
                anchors,
                memo,
                None,
                None,
                watermark=watermark,
                policy=policy,
            )
            continue
        if ch in ")]}>":
            content = _strict_frame_run_glued_content_start(
                text, end, query_field, anchors, memo
            )
            if content is not None:
                end = _strict_value_end_scan(
                    text,
                    content,
                    _STRICT_COMMA_RECORD_TAIL,
                    query_field,
                    anchors,
                    memo,
                    None,
                    None,
                    watermark=watermark,
                    policy=policy,
                )
                continue
        break
    return end


def _strict_known_scheme_bare_fail_closed_end(
    text: str,
    scan_from: int,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    *,
    frame_start: int | None = None,
    wrapper: _QuoteFrame | None = None,
    bare_kind: str | None = None,
    policy: str = "scheme_correlation",
) -> int:
    fail_end = _auth_fail_closed_end(
        text, scan_from, query_field, anchors, memo, policy=policy
    )
    if wrapper is None or frame_start is None:
        return fail_end
    clamp_kind = (
        _bare_kind_from_query_field(query_field) if bare_kind is None else bare_kind
    )
    resolved = _clamp_wrapper_quote_end(
        text, scan_from, fail_end, wrapper, frame_start, clamp_kind, anchors, memo
    )
    return fail_end if resolved is None else resolved


_strict_known_bare_fail_closed_end_impl = _strict_known_scheme_bare_fail_closed_end


def _clean_structural_tail_from(
    text: str,
    start: int,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> int | None:
    """Rescan a structural tail as a plain frame run."""
    kind, end = _frame_run_scan(text, start, True, query_field, anchors, memo, None)
    return end if kind == "clean" else None


def _record_tail_landing(
    text: str,
    i: int,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> tuple[str, int]:
    """Non-recursive leaf classifier for the tail after `,`/`;`."""
    n = len(text)
    if not _is_strict_record_tail(text, i + 1):
        return ("reject", 0)
    nxt = _skip_python_non_eol_space(text, i + 1)
    if _auth_param_quote_frame(text, nxt) is not None and _is_strict_json_sibling_prefix(
        text, nxt, query_field, False, memo.quote_closer
    ):
        return ("clean", nxt)
    if nxt < n and text[nxt] in ",;:&)]}>\"'\\":
        return ("continue", i)
    return ("clean", nxt)


def _separator_tail_guard_policy(policy: str) -> str:
    """Nested known schemes after an explicit separator fail closed even where
    direct whitespace prose keeps the known-scheme boundary's narrower
    reserved-anchor policy."""
    return "scheme_correlation" if policy == "inactive_reserved" else policy


def _redacted_scheme_credential_end(
    text: str, pos: int, limit: int | None
) -> int | None:
    """End of a locally redacted `<scheme> ***` token at `pos`, with its value
    boundary reaching `limit` when supplied or a strict value boundary."""
    scheme_end = _leading_known_scheme_end(text, pos)
    if scheme_end is None:
        return None
    cred = _skip_known_scheme_separator(text, scheme_end)
    end = cred + 3
    if not text.startswith("***", cred):
        return None
    if limit == end or _is_strict_value_boundary(text, end):
        return end
    return None


def _redacted_tail_token_end(text: str, pos: int) -> int | None:
    """End of an already-redacted value (`***` or `<scheme> ***`) at `pos`."""
    if text.startswith("***", pos) and _is_strict_value_boundary(text, pos + 3):
        return pos + 3
    return _redacted_scheme_credential_end(text, pos, None)


def _redacted_tail_chain_end(text: str, after: int) -> int | None:
    """End of the consecutive redacted value chain, or `None` for a malformed
    status diagnostic. Ordinary prose and structural boundaries are left to
    the caller's forward scan."""
    n = len(text)
    while True:
        pos = _skip_python_non_eol_space(text, after)
        spaced = pos > after
        if spaced and text.startswith("::", pos):
            status_start = _skip_python_non_eol_space(text, pos + 2)
            if (
                status_start > pos + 2
                and status_start + 3 <= n
                and text[status_start] in "12345"
                and text[status_start + 1] in _ASCII_DIGITS
                and text[status_start + 2] in _ASCII_DIGITS
            ):
                status_end = status_start + 3
                ch = text[status_end : status_end + 1]
                if ch in ("", "\r", "\n"):
                    return after
                if ch.isspace():
                    pos = _skip_python_non_eol_space(text, status_end)
                elif ch in ",;:&)]}>\"'\\":
                    pos = status_end
                else:
                    return None
        if pos < n and text[pos] in ",;&":
            pos = _skip_python_non_eol_space(text, pos + 1)
        end = _redacted_tail_token_end(text, pos)
        if end is not None:
            after = end
            continue
        return after


def _tail_suffix_mode(policy: str) -> str:
    return (
        "credential_aware"
        if policy in (
            "scheme_correlation",
            "unclosed_quoted",
            "structural_landing",
        )
        else "legacy_residual"
    )


def _legacy_companion_scheme_at(text: str, pos: int, scheme_end: int) -> bool:
    if text[pos:scheme_end].lower() not in (
        "bearer",
        "token",
        "basic",
    ):
        return False
    cred = _skip_known_scheme_separator(text, scheme_end)
    if cred >= len(text) or text[cred] in "\r\n":
        return False
    i = cred
    while i < len(text) and not text[i].isspace() and text[i] not in ",;\"'\\":
        i += 1
    value = text[cred:i]
    return len(value.encode("utf-8")) >= _BARE_AUTH_MIN_VALUE_BYTES and any(
        _is_ascii_digit(c) for c in value
    )


def _nested_known_scheme_tail_rejects(text: str, pos: int, limit: int) -> bool:
    """Whether a nested known scheme still carries a live credential-like
    non-boundary, treating a locally redacted `<scheme> ***` token as clean so
    the caller's forward scan owns its continuation."""
    scheme_end = _leading_known_scheme_end(text, pos)
    if scheme_end is None:
        return False
    cred = _skip_known_scheme_separator(text, scheme_end)
    if _redacted_scheme_credential_end(text, pos, limit) is not None:
        return False
    if cred >= len(text) or text[cred] in "\r\n":
        return False
    if _is_strict_value_boundary(text, cred):
        return False
    return True


def _preceded_by_literal_whitespace_atom(text: str, i: int, start: int) -> bool:
    """Whether `i` sits just past a literal whitespace escape atom that began
    at or after `start`, so the atom's trailing letter is not a word byte."""
    if i == 0 or i <= start or text[i - 1] not in "tnr":
        return False
    letter = i - 1
    if letter == 0 or text[letter - 1] != "\\":
        return False
    run_start = letter - 1
    while run_start > start and text[run_start - 1] == "\\":
        run_start -= 1
    return (letter - run_start) % 2 == 1


def _is_auth_word_boundary_at(text: str, i: int, start: int) -> bool:
    if i == start or _preceded_by_literal_whitespace_atom(text, i, start):
        return True
    prev = text[i - 1]
    return not ((prev.isascii() and prev.isalnum()) or prev in "_.-")


def _quote_content_has_guarded_credential(
    text: str,
    start: int,
    end: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether a bounded closed-quote content span contains a nested
    known-scheme credential or a separator continuation."""
    i = max(start, 0)
    end = min(end, len(text))
    while i < end:
        ch = text[i]
        if ch == "\\":
            atom_end = _literal_whitespace_escape_end(text, i)
            if atom_end is not None:
                i = atom_end
                continue
        if ch.isascii() and ch.isalpha():
            boundary = _is_auth_word_boundary_at(text, i, start)
            if boundary:
                redacted_end = _redacted_scheme_credential_end(text, i, end)
                if redacted_end is not None:
                    chain_end = _redacted_tail_chain_end(text, redacted_end)
                    if chain_end is None:
                        return True
                    if chain_end >= end:
                        break
                    i = chain_end
                    continue
                if _nested_known_scheme_tail_rejects(text, i, end):
                    return True
        if ch in ",;&":
            tail = _skip_auth_whitespace(text, i + 1)
            if tail < end and _tail_guard_rejects(
                text, tail, bare_kind, anchors, "scheme_correlation", memo
            ):
                return True
        i += 1
    return False


def _prose_tail_clean_end(
    text: str,
    i: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    mode: str,
    memo: _AnchorScanMemo,
) -> int | None:
    """End of a clean prose tail, or `None` when trailing prose after a
    resolved credential contains a nested known-scheme credential (in
    credential-aware mode), a credential-bearing closed quote, or a
    record/query separator whose continuation is guarded. Closed quotes are
    skipped after checking their content; an unclosed quote fails closed."""
    query_field = _bare_query_field(bare_kind)
    n = len(text)
    start = i
    while i < n:
        ch = text[i]
        if ch == "\\":
            atom_end = _literal_whitespace_escape_end(text, i)
            if atom_end is not None:
                i = atom_end
                continue
        word_boundary = _is_auth_word_boundary_at(text, i, start)
        if (
            ch.isascii()
            and ch.isalnum()
            and word_boundary
            and _is_following_header_anchor_boundary_at(
                text, i, anchors, query_field, memo
            )
        ):
            return i
        if (
            mode == "credential_aware"
            and ch.isascii()
            and ch.isalpha()
            and word_boundary
        ):
            redacted_end = _redacted_scheme_credential_end(text, i, n)
            if redacted_end is not None:
                chain_end = _redacted_tail_chain_end(text, redacted_end)
                if chain_end is None:
                    return None
                i = chain_end
                continue
            if _nested_known_scheme_tail_rejects(text, i, n):
                return None
        if ch in "\r\n":
            return i
        if ch in "\"'\\":
            qf = _auth_param_quote_frame(text, i)
            if qf is not None:
                (kind, quote), open_len = qf
                if (
                    _is_json_outer_quote_closer(text, i, memo.quote_closer)
                    or _is_strict_outer_quote_closer_with_kind(
                        text, i + open_len, bare_kind, memo, anchors
                    )
                    or _serialized_outer_quote_run_start(text, i, 0, memo.quote_closer)
                    is not None
                ):
                    return i
                closer = _find_auth_quote_closer(
                    text, i + open_len, kind, quote, query_field, memo.quote_closer
                )
                if closer is not None:
                    if _quote_content_has_guarded_credential(
                        text,
                        i + open_len,
                        closer,
                        bare_kind,
                        anchors,
                        memo,
                    ):
                        return None
                    i = closer + _auth_frame_closer_len(kind)
                    continue
                return None
        if ch in ",;&":
            tail = _skip_auth_whitespace(text, i + 1)
            if _tail_guard_rejects(
                text, tail, bare_kind, anchors, "scheme_correlation", memo
            ):
                return None
        i += 1
    return n


def _prose_tail_has_guarded_separator(
    text: str,
    i: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    mode: str,
    memo: _AnchorScanMemo,
) -> bool:
    return (
        _prose_tail_clean_end(text, i, bare_kind, anchors, mode, memo) is None
    )


def _literal_escape_tail_rejects(
    text: str,
    pos: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> bool:
    pos = _skip_auth_whitespace(text, pos)
    return _tail_guard_rejects(
        text, pos, bare_kind, anchors, "scheme_correlation", memo
    )


def _classify_landing_tail(
    text: str,
    landing: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    policy: str,
    mode: str,
    memo: _AnchorScanMemo,
) -> tuple[str, int]:
    """Classify the continuation after a structural closer run, colon,
    separator, or literal whitespace escape."""
    if policy == "none":
        return ("clean", landing)
    effective_policy = (
        "scheme_correlation" if policy == "structural_landing" else policy
    )
    n = len(text)
    query_field = _bare_query_field(bare_kind)
    pos = landing
    structural = pos < n and text[pos] in ")]}>"
    while pos < n and text[pos] in ")]}>":
        pos += 1
    if structural:
        while True:
            nxt = _skip_auth_whitespace(text, pos)
            if nxt > pos:
                pos = nxt
            if pos < n and text[pos] in ":,;&":
                pos += 1
            else:
                break
    elif pos < n:
        if text[pos] in ":,;&":
            pos = _skip_auth_whitespace(text, pos + 1)
        elif text[pos] in " \t":
            pos = _skip_auth_whitespace(text, pos)
        elif text[pos] == "\\":
            atom_end = _literal_whitespace_escape_end(text, pos)
            if atom_end is not None:
                pos = _skip_auth_whitespace(text, atom_end)
    if _tail_guard_rejects(text, pos, bare_kind, anchors, effective_policy, memo):
        return ("reject", 0)
    if pos < n and text[pos] == ":" and _prose_tail_clean_end(
        text, pos, bare_kind, anchors, mode, memo
    ) is None:
        return ("reject", 0)
    qf = _auth_param_quote_frame(text, pos)
    if pos < n and text[pos] in "\"'" and qf is not None:
        (kind, quote), open_len = qf
        if _is_json_outer_quote_closer(text, pos, memo.quote_closer) or (
            _is_strict_outer_quote_closer_with_kind(
                text, pos + open_len, bare_kind, memo, anchors
            )
        ):
            return ("clean", pos)
        closer = _find_auth_quote_closer(
            text, pos + open_len, kind, quote, query_field, memo.quote_closer
        )
        if closer is None:
            memo.landing_quote_rejected = True
            return ("reject", 0)
        if _quote_content_has_guarded_credential(
            text, pos + open_len, closer, bare_kind, anchors, memo
        ):
            return ("reject", 0)
        after = _skip_auth_whitespace(text, closer + _auth_frame_closer_len(kind))
        if (
            _tail_guard_rejects(text, after, bare_kind, anchors, effective_policy, memo)
            or _prose_tail_clean_end(text, after, bare_kind, anchors, mode, memo) is None
        ):
            return ("reject", 0)
    return ("clean", pos)


def _tail_guard_rejects(
    text: str,
    pos: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    policy: str,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether a skipped-whitespace tail still carries material a guarded
    scorer must fail closed on."""
    if policy in ("none", "structural_landing"):
        return False
    query_field = _bare_query_field(bare_kind)
    inactive_reserved = (
        _is_reserved_anchor_shape_at(text, pos)
        and not _is_following_header_anchor_boundary_at(
            text, pos, anchors, query_field, memo
        )
    )
    if policy == "inactive_reserved":
        return inactive_reserved
    scheme_end = _leading_known_scheme_end(text, pos)
    already_masked_scheme = (
        _redacted_scheme_credential_end(text, pos, None) is not None
    )
    return (
        inactive_reserved
        or (scheme_end is not None and not already_masked_scheme)
        or _correlation_token_end(text, pos) is not None
        or (
            text.startswith("***", pos)
            and not _is_strict_value_boundary(text, pos + 3)
        )
    )


def _is_escaped_wrapper_close_before_json_delimiter(
    text: str,
    at: int,
    quote: str,
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> bool:
    return (
        text[at : at + 3] == "\\" + quote + quote
        and _is_strict_outer_quote_closer_with_kind(
            text, at + 3, bare_kind, memo, anchors
        )
    )


def _auth_tail_boundary_end(
    text: str,
    i: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    policy: str,
    allow_json_outer_quote_closer: bool,
    memo: _AnchorScanMemo,
) -> int | None:
    """Shared bare/status structural tail-boundary classifier. Returns the
    clean landing endpoint or `None` when the tail is not clean."""
    query_field = _bare_query_field(bare_kind)
    n = len(text)

    separator_policy = _separator_tail_guard_policy(policy)

    def record_tail_end(at: int) -> int | None:
        end = _clean_auth_record_tail_end(text, at, query_field, anchors, memo)
        if end is None:
            return None
        if _tail_guard_rejects(
            text, end, bare_kind, anchors, separator_policy, memo
        ):
            return None
        return end

    if i >= n:
        return i
    ch = text[i]
    if ch == "&":
        if (
            query_field
            and _tail_guard_rejects(
                text,
                _skip_auth_whitespace(text, i + 1),
                bare_kind,
                anchors,
                separator_policy,
                memo,
            )
        ):
            return None
        if (
            query_field
            or record_tail_end(i) is not None
            or _is_strict_field_or_delegable_anchor_at(
                text, i + 1, anchors, query_field, memo
            )
        ):
            return i
        return None
    if ch in ",;":
        end = record_tail_end(i)
        if end is not None:
            return end
        if _is_following_header_anchor_boundary_at(
            text, i + 1, anchors, query_field, memo
        ):
            return i
        return None
    if ch in ")]}>":
        if (
            _strict_frame_run_glued_content_start(
                text, i, query_field, anchors, memo
            )
            is None
            and _classify_landing_tail(
                text,
                i,
                bare_kind,
                anchors,
                policy,
                _tail_suffix_mode(policy),
                memo,
            )[0]
            == "clean"
        ):
            return i
        return None
    if ch == ":":
        if (
            _classify_landing_tail(
                text,
                i,
                bare_kind,
                anchors,
                policy,
                _tail_suffix_mode(policy),
                memo,
            )[0]
            == "clean"
        ):
            return i
        return None
    if ch in "\"'":
        if (
            (allow_json_outer_quote_closer or bare_kind == _BARE_KIND_URI_QUERY)
            and _is_json_outer_quote_closer(text, i, memo.quote_closer)
        ) or _is_strict_outer_quote_closer_with_kind(
            text, i + 1, bare_kind, memo, anchors
        ):
            return i
        return None
    if ch == "\\":
        if (
            allow_json_outer_quote_closer or bare_kind == _BARE_KIND_URI_QUERY
        ) and _serialized_outer_quote_run_start(text, i, 0, memo.quote_closer) is not None:
            return i
        run_end = i
        while run_end < n and text[run_end] == "\\":
            run_end += 1
        run_len = run_end - i
        atom_end = _literal_whitespace_escape_end(text, i)
        if atom_end is not None:
            letter = text[atom_end - 1]
            guarded = policy != "none" and _literal_escape_tail_rejects(
                text, atom_end, bare_kind, anchors, memo
            )
            if guarded:
                return None
            if letter == "t" and not (
                bare_kind == _BARE_KIND_URI_QUERY
                or _is_anchor_at(
                    text,
                    _skip_auth_whitespace(text, atom_end),
                    anchors,
                    query_field,
                    memo,
                )
            ):
                return None
            return i
        if run_len == 1:
            nxt = text[run_end : run_end + 1]
            if nxt == "" or nxt in "\r\n":
                return i
            if nxt in "\"'":
                if _is_strict_outer_quote_closer_with_kind(
                    text, run_end + 1, bare_kind, memo, anchors
                ) or _is_escaped_wrapper_close_before_json_delimiter(
                    text, run_end + 1, nxt, bare_kind, anchors, memo
                ):
                    return i
                return None
            return None
        return None
    if not ch.isspace() or _is_clean_auth_whitespace_tail(
        text, i, bare_kind, anchors, memo, policy
    ):
        return i
    return None


def _whitespace_tail_landing(
    text: str,
    i: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    policy: str = "none",
) -> tuple[str, int]:
    """Non-recursive leaf classifier for the whitespace tail. Complete closed
    quotes and whitespace-flanked `:: <HTTP status>` diagnostics join the walk
    iteratively; other structural runs continue as a plain frame run."""
    query_field = _bare_query_field(bare_kind)
    n = len(text)
    while True:
        nxt = _skip_python_non_eol_space(text, i)
        if nxt > i and _tail_guard_rejects(
            text, nxt, bare_kind, anchors, policy, memo
        ):
            return ("reject", 0)
        quote_frame = _auth_param_quote_frame(text, nxt)
        if quote_frame is not None:
            frame, open_len = quote_frame
            kind, quote = frame
            closer = _find_auth_quote_closer(
                text, nxt + open_len, kind, quote, query_field, memo.quote_closer
            )
            if closer is not None:
                after_quote = closer + _auth_frame_closer_len(kind)
                empty = not text[nxt + open_len : closer].strip()
                glued_content = after_quote < n and (
                    not text[after_quote].isspace()
                    and text[after_quote] not in ",;:&)]}>\"'\\"
                )
                if not (empty and glued_content):
                    if policy != "none" and _quote_content_has_guarded_credential(
                        text,
                        nxt + open_len,
                        closer,
                        bare_kind,
                        anchors,
                        memo,
                    ):
                        return ("reject", 0)
                    i = after_quote
                    continue
        if nxt > i and text[nxt : nxt + 2] == "::":
            status_start = _skip_python_non_eol_space(text, nxt + 2)
            if (
                status_start > nxt + 2
                and status_start + 3 <= n
                and text[status_start] in "12345"
                and text[status_start + 1] in _ASCII_DIGITS
                and text[status_start + 2] in _ASCII_DIGITS
            ):
                status_end = status_start + 3
                ch = text[status_end : status_end + 1]
                if ch in ("", "\r", "\n"):
                    return ("clean", status_end)
                if ch in ",;&)]}>\"'\\":
                    end = _auth_tail_boundary_end(
                        text, status_end, bare_kind, anchors, policy, True, memo
                    )
                    if end is not None:
                        if policy in (
                            "none",
                            "structural_landing",
                        ) or not _prose_tail_has_guarded_separator(
                            text,
                            end,
                            bare_kind,
                            anchors,
                            _tail_suffix_mode(policy),
                            memo,
                        ):
                            return ("clean", end)
                if ch.isspace():
                    i = status_end
                    continue
                if _is_anchor_separator_at(
                    text, status_end, anchors, query_field, memo
                ):
                    return ("clean", status_end)
        clean_end = nxt
        if policy != "none":
            prose_end = _prose_tail_clean_end(
                text, nxt, bare_kind, anchors, _tail_suffix_mode(policy), memo
            )
            if prose_end is None:
                return ("reject", 0)
            clean_end = prose_end
        if nxt < n and text[nxt] in ",;:&)]}>\"'\\":
            return ("continue", i)
        return ("clean", clean_end)


def _clean_auth_record_tail_end(
    text: str,
    i: int,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> int | None:
    """Return the clean endpoint after record punctuation, if it has one."""
    kind, at = _record_tail_landing(text, i, query_field, memo)
    if kind == "reject":
        return None
    if kind == "continue":
        return _clean_structural_tail_from(text, at, query_field, anchors, memo)
    return at


def _is_clean_auth_record_tail(
    text: str,
    i: int,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether record punctuation has no malformed structural credential tail."""
    return _clean_auth_record_tail_end(text, i, query_field, anchors, memo) is not None


def _clean_auth_whitespace_tail_end(
    text: str,
    i: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    policy: str = "none",
) -> int | None:
    """Return the clean endpoint after whitespace, if the tail is clean."""
    query_field = _bare_query_field(bare_kind)
    kind, at = _whitespace_tail_landing(text, i, bare_kind, anchors, memo, policy)
    if kind == "reject":
        return None
    if kind == "continue":
        end = _clean_structural_tail_from(text, at, query_field, anchors, memo)
        if end is None:
            return None
        if policy != "none" and text[end : end + 1] == "&":
            return None
        return end
    return at


def _is_clean_auth_whitespace_tail(
    text: str,
    i: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    policy: str = "none",
) -> bool:
    """Whether whitespace has clean prose, a field, or an outer-frame tail."""
    return (
        _clean_auth_whitespace_tail_end(text, i, bare_kind, anchors, memo, policy)
        is not None
    )


def _is_auth_value_tail_boundary(
    text: str,
    i: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    policy: str = "none",
) -> bool:
    """Whether the stop character at `i` after an ordinary bare auth token is
    a clean single-token boundary rather than a glued malformed tail."""
    return _auth_tail_boundary_end(text, i, bare_kind, anchors, policy, False, memo) is not None


def _strict_known_scheme_quoted(
    text: str,
    start: int,
    value: int,
    frame: tuple[str, str],
    frame_start: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    *,
    wrapper: _QuoteFrame | None = None,
) -> tuple[int, int] | None:
    """The span of a quoted credential whose content starts at `value`."""
    query_field = _bare_query_field(bare_kind)
    kind, quote = frame
    # An enclosing wrapper quote stays outside the credential when its
    # immediate-empty tail reaches the closing quote.
    wrapped = wrapper is not None
    if _is_strict_known_scheme_quote_empty(
        text, value, frame, frame_start, bare_kind, anchors, memo
    ):
        return None
    outcome, pos = _scan_auth_quote_closer(
        text, value, kind, quote, query_field, memo.quote_closer
    )
    closed_end: int | None = None
    if outcome == "closed":
        closed_end = pos + _auth_frame_closer_len(kind)
    elif outcome == "malformed" and _is_frame_json_outer_quote_closer(
        text, pos, kind, quote, memo.quote_closer
    ):
        return _checked_auth_span(text, (start, pos))
    empty_amp_content: int | None = None
    if closed_end is not None:
        immediate_empty_amp = (
            not query_field
            and outcome == "closed"
            and pos == value
            and text[closed_end : closed_end + 1] == "&"
        )
        if immediate_empty_amp:
            context = _StrictFrameContext(
                frame_start=frame_start,
                role=_ROLE_INITIAL,
                comma_blocks_eq=False,
            )
            result_kind, content = _frame_run_scan(
                text, closed_end, True, query_field, anchors, memo, context
            )
            if result_kind == "clean":
                return None
            empty_amp_content = content
        elif (
            _is_strict_known_scheme_quoted_tail_boundary(
                text, closed_end, bare_kind, anchors, memo
            )
            and not _strict_quoted_tail_has_guarded_content(
                text,
                closed_end,
                bare_kind,
                anchors,
                (
                    "legacy_residual"
                    if text[value : closed_end - _auth_frame_closer_len(kind)] == "***"
                    else "credential_aware"
                ),
                memo,
            )
        ) or _is_frame_json_outer_quote_closer(
            text, closed_end, kind, quote, memo.quote_closer
        ) or (
            kind in ("escaped_quoted", "double_escaped_quoted")
            and _is_escaped_wrapper_close_before_json_delimiter(
                text, closed_end, quote, bare_kind, anchors, memo
            )
        ):
            return _checked_auth_span(text, (start, closed_end))
    if empty_amp_content is not None:
        scan_from = empty_amp_content
    elif closed_end is not None:
        scan_from = closed_end
    else:
        content = _strict_outer_frame_content_start(
            text, value, query_field, anchors, memo, None
        )
        scan_from = value if content is None else content
    stop_at_query_amp = closed_end is not None and query_field
    scan_policy = (
        "scheme_correlation" if closed_end is not None else "unclosed_quoted"
    )
    watermark = _CleanTailWatermark()
    end = _strict_value_end_scan(
        text,
        scan_from,
        _STRICT_COMMA_RECORD_TAIL,
        stop_at_query_amp,
        anchors,
        memo,
        None,
        wrapper,
        watermark=watermark,
        policy=scan_policy,
    )
    while end < len(text):
        ch = text[end]
        if ch == "&":
            if stop_at_query_amp:
                newline_positions = (
                    text.find("\r", end + 1),
                    text.find("\n", end + 1),
                )
                line_end = min(
                    (pos for pos in newline_positions if pos >= 0),
                    default=len(text),
                )
                quote_stop, _ = _auth_bare_query_value_stop(text, end + 1, line_end)
                if quote_stop != "fail_closed":
                    break
            if _is_anchor_at(text, end + 1, anchors, stop_at_query_amp, memo):
                break
            end = _strict_value_end_scan(
                text,
                end + 1,
                _STRICT_COMMA_RECORD_TAIL,
                stop_at_query_amp,
                anchors,
                memo,
                None,
                wrapper,
                watermark=watermark,
                policy=scan_policy,
            )
            continue
        if ch in "\"'":
            if (
                wrapped
                and outcome == "closed"
                and pos == value
                and _is_strict_outer_quote_closer_with_kind(
                    text, end + 1, bare_kind, memo, anchors
                )
            ):
                break
            resume = (
                _advance_frame_content_start(text, end, True, memo)
                if query_field
                else end + 1
            )
            if query_field and resume == end + 1:
                newline_positions = (
                    text.find("\r", resume),
                    text.find("\n", resume),
                )
                end = min(
                    (pos for pos in newline_positions if pos >= 0),
                    default=len(text),
                )
                break
            end = _strict_value_end_scan(
                text,
                resume,
                _STRICT_COMMA_RECORD_TAIL,
                stop_at_query_amp,
                anchors,
                memo,
                None,
                wrapper,
                watermark=watermark,
                policy=scan_policy,
            )
            continue
        if ch in ")]}>":
            content = _strict_frame_run_glued_content_start(
                text, end, stop_at_query_amp, anchors, memo
            )
            if content is not None:
                end = _strict_value_end_scan(
                    text,
                    content,
                    _STRICT_COMMA_RECORD_TAIL,
                    stop_at_query_amp,
                    anchors,
                    memo,
                    None,
                    wrapper,
                    watermark=watermark,
                    policy=scan_policy,
                )
                continue
        break
    end = _clamp_enclosing_wrapper_end(
        text,
        scan_from,
        frame_start,
        frame,
        end,
        bare_kind,
        anchors,
        memo,
        wrapper,
    )
    return _checked_auth_span(text, (start, end))


def _strict_quoted_tail_has_guarded_content(
    text: str,
    i: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    mode: str,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether a clean quoted tail carries a live guarded suffix."""
    policy = (
        "inactive_reserved" if mode == "legacy_residual" else "scheme_correlation"
    )
    return (
        _classify_landing_tail(text, i, bare_kind, anchors, policy, mode, memo)[0]
        == "reject"
    ) or _strict_tail_has_later_escaped_quote_sibling(text, i)


def _strict_tail_has_later_escaped_quote_sibling(text: str, start: int) -> bool:
    """Whether the record tail after a closed quoted frame carries a later
    comma/semicolon-separated escaped quote sequence before a line break or an
    unescaped outer quote, as in `", status=200, \\"fake\\": \\"tail"`
    inside an escaped wrapper. Such sibling-shaped content fails closed."""
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in "\r\n":
            return False
        if ch in "\"'" and not _has_odd_preceding_backslashes_since(text, i):
            return False
        if ch in ",;":
            nxt = _skip_hspace(text, i + 1)
            if text[nxt : nxt + 1] == "\\":
                return True
            i = nxt
            continue
        i += 1
    return False


def _is_strict_known_scheme_quoted_tail_boundary(
    text: str,
    i: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether a closed quote ends a bare known-scheme credential."""
    query_field = _bare_query_field(bare_kind)
    n = len(text)
    if i >= n:
        return True
    ch = text[i]
    if ch in ",;":
        return _is_clean_auth_record_tail(
            text, i, query_field, anchors, memo
        ) or _is_anchor_at(text, i + 1, anchors, query_field, memo)
    if ch == "&":
        return (
            query_field
            or _is_clean_auth_record_tail(text, i, query_field, anchors, memo)
            or _is_strict_field_or_delegable_anchor_at(
                text, i + 1, anchors, query_field, memo
            )
        )
    if ch in ")]}>":
        return (
            _strict_frame_run_glued_content_start(
                text, i, query_field, anchors, memo
            )
            is None
        )
    if ch in "\"'":
        return False
    if ch == "\\":
        nxt = text[i + 1 : i + 2]
        if nxt == "" or nxt in "\r\nnr":
            return True
        if nxt == "t":
            return bare_kind == _BARE_KIND_URI_QUERY or _is_anchor_at(
                text, i + 2, anchors, query_field, memo
            )
        return False
    return (
        (ch.isspace() and _is_clean_auth_whitespace_tail(text, i, bare_kind, anchors, memo))
        or _is_anchor_at(text, i, anchors, query_field, memo)
        or _is_anchor_separator_at(text, i, anchors, query_field, memo)
    )


def _is_strict_structural_quoted_tail_boundary(
    text: str,
    i: int,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether a closed quote ends a structurally complete sibling/handoff tail.
    Unlike `_is_strict_known_scheme_quoted_tail_boundary`, whitespace only leads
    an actual record end, a structural closer, or a genuine logfmt boundary."""
    n = len(text)
    at = i
    while at < n and text[at] not in "\r\n" and text[at].isspace():
        at += 1
    if at >= n or text[at] in "\r\n":
        return True
    ch = text[at]
    if ch in ",;":
        nxt = _skip_hspace(text, at + 1)
        if nxt >= n or text[nxt] in "\r\n":
            return True
        return _is_non_anchor_logfmt_field_at(text, nxt)
    if ch == "&":
        return (
            query_field
            or at + 1 >= n
            or text[at + 1] in "\r\n"
            or _is_non_anchor_logfmt_field_at(text, at + 1)
            or _is_strict_field_or_delegable_anchor_at(
                text, at + 1, anchors, query_field, memo
            )
        )
    if ch in ")]}>":
        return (
            _strict_frame_run_glued_content_start(
                text, at, query_field, anchors, memo
            )
            is None
        )
    if ch in "\"'":
        return False
    if ch == "\\":
        nxt = text[at + 1 : at + 2]
        if nxt == "" or nxt in "\r\nnr":
            return True
        if nxt == "t":
            return _is_anchor_at(text, at + 2, anchors, query_field, memo)
        return False
    return _is_anchor_at(text, at, anchors, query_field, memo) or _is_anchor_separator_at(
        text, at, anchors, query_field, memo
    )


def _handoff_punctuation_tail(
    text: str,
    pos: int,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> tuple[str, int | None]:
    """Classify the comma/semicolon tail after a partial owner's accepted value
    or outer quote."""
    n = len(text)
    nxt = _skip_hspace(text, pos + 1)
    if nxt == pos + 1:
        return (
            ("accept", None)
            if _is_strict_record_tail(text, nxt)
            or _is_following_json_sibling(
                text, nxt, query_field, False, memo.quote_closer, True
            )
            else ("continue", nxt)
        )
    if nxt >= n or text[nxt] in "\r\n":
        return ("accept", None)
    if (
        text[pos] == ","
        and text[nxt] == "\\"
        and (nxt + 1 >= n or text[nxt + 1] in "\r\nnr")
    ):
        return ("accept", None)
    if _is_following_json_sibling(
        text, nxt, query_field, False, memo.quote_closer, True
    ):
        return ("accept", None)
    if _classify_anchor_at(text, nxt) is not None:
        return ("continue", nxt)
    return ("continue", nxt)


def _strict_json_value_end(
    text: str,
    pos: int,
    query_field: bool,
    following_key_plain_only: bool,
    memo: _QuoteCloserMemo,
    *,
    allow_escaped_ws: bool = False,
) -> int | None:
    """End offset of one complete strict JSON value at `pos`, or `None` when
    malformed. Containers use an explicit stack so nested untrusted input
    cannot exhaust Python's call stack; callers validate the following tail."""
    n = len(text)
    stack: list[str] = []
    i = _skip_json_ws(text, pos, allow_escaped_ws)
    state = "value"
    while True:
        if state == "value":
            i = _skip_json_ws(text, i, allow_escaped_ws)
            if i < n and text[i] in "[{":
                stack.append(text[i])
                i += 1
                state = "value_or_close" if text[i - 1] == "[" else "key_or_close"
            elif i < n and text[i] in "\"'\\":
                plain_only = following_key_plain_only and not stack
                end = _json_quoted_element_end(
                    text, i, query_field, plain_only, memo
                )
                if end is None:
                    return None
                i = end
                if not stack:
                    return i
                state = "comma_or_close"
            else:
                end = None
                for literal in ("true", "false", "null"):
                    if text.startswith(literal, i):
                        end = i + len(literal)
                        break
                if end is None:
                    end = _json_number_end(text, i)
                if end is None:
                    return None
                i = end
                if not stack:
                    return i
                state = "comma_or_close"
        elif state == "value_or_close":
            i = _skip_json_ws(text, i, allow_escaped_ws)
            if i < n and text[i] == "]":
                stack.pop()
                i += 1
                if not stack:
                    return i
                state = "comma_or_close"
            else:
                state = "value"
        elif state == "key_or_close":
            i = _skip_json_ws(text, i, allow_escaped_ws)
            if i < n and text[i] == "}":
                stack.pop()
                i += 1
                if not stack:
                    return i
                state = "comma_or_close"
            else:
                state = "key"
        elif state == "key":
            i = _skip_json_ws(text, i, allow_escaped_ws)
            frame = _quote_frame_at(text, i)
            if frame is None:
                return None
            (escaped, _), length = frame
            plain_only = following_key_plain_only and len(stack) == 1
            if plain_only and escaped:
                return None
            found = False

            def accept(value_start: int) -> bool:
                nonlocal i, found
                i = value_start
                found = True
                return True

            _following_quoted_key_value_starts(
                text, i + length, accept, allow_escaped_ws=allow_escaped_ws
            )
            if not found:
                return None
            state = "value"
        else:
            i = _skip_json_ws(text, i, allow_escaped_ws)
            opener = stack[-1]
            if i < n and opener == "[" and text[i] == ",":
                i += 1
                state = "value"
            elif i < n and opener == "{" and text[i] == ",":
                i += 1
                state = "key"
            elif i < n and (
                (opener == "[" and text[i] == "]")
                or (opener == "{" and text[i] == "}")
            ):
                stack.pop()
                i += 1
                if not stack:
                    return i
            else:
                return None


def _strict_json_quoted_member_end(
    text: str,
    pos: int,
    query_field: bool,
    following_key_plain_only: bool,
    quoted_key_members: str,
    memo: _QuoteCloserMemo,
    *,
    allow_escaped_ws: bool = False,
) -> int | None:
    i = _skip_json_ws(text, pos, allow_escaped_ws)
    frame = _quote_frame_at(text, i)
    if frame is None:
        return None
    (escaped, _), length = frame
    allowed = (
        not escaped
        if quoted_key_members == "plain"
        else not following_key_plain_only or not escaped
    )
    if not allowed:
        return None
    found: int | None = None

    def accept(value_start: int) -> bool:
        nonlocal found
        end = _strict_json_value_end(
            text,
            value_start,
            query_field,
            False,
            memo,
            allow_escaped_ws=allow_escaped_ws,
        )
        if end is not None:
            found = end
            return True
        return False

    _following_quoted_key_value_starts(
        text, i + length, accept, allow_escaped_ws=allow_escaped_ws
    )
    return found


def _strict_json_sibling_item_end(
    text: str,
    pos: int,
    query_field: bool,
    following_key_plain_only: bool,
    quoted_key_members: str,
    memo: _QuoteCloserMemo,
    *,
    allow_escaped_ws: bool = False,
) -> int | None:
    i = _skip_json_ws(text, pos, allow_escaped_ws)
    found = _strict_json_quoted_member_end(
        text,
        i,
        query_field,
        following_key_plain_only,
        quoted_key_members,
        memo,
        allow_escaped_ws=allow_escaped_ws,
    )
    if found is not None:
        return found
    return _strict_json_value_end(
        text,
        i,
        query_field,
        following_key_plain_only,
        memo,
        allow_escaped_ws=allow_escaped_ws,
    )


def _is_quoted_key_member_sibling(
    text: str,
    pos: int,
    query_field: bool,
    plain_only: bool,
    full_sibling_tail: bool,
    wrapper: _QuoteFrame | None,
    memo: _QuoteCloserMemo,
) -> bool:
    """Whether `pos` after a comma opens a quoted `"key": value` member whose
    tail is clean. Standalone quoted strings are not siblings here, and inside
    an unclosed outer wrapper inner quoted key/value pairs are payload."""
    if wrapper is not None:
        return False
    i = _skip_hspace(text, pos)
    frame = _quote_frame_at(text, i)
    if frame is None:
        return False
    (escaped, _), length = frame
    if plain_only and escaped:
        return False
    member_end: int | None = None

    def accept(value_start: int) -> bool:
        nonlocal member_end
        end = _strict_json_value_end(
            text, value_start, query_field, plain_only, memo
        )
        if end is None:
            return False
        member_end = end
        return True

    _following_quoted_key_value_starts(text, i + length, accept)
    if member_end is None:
        return False
    if full_sibling_tail:
        return _is_strict_json_sibling_sequence_tail(
            text,
            member_end,
            query_field,
            plain_only,
            "representation",
            memo,
            allow_logfmt_tail=False,
        )
    return _is_strict_json_sibling_delimiter_tail(text, member_end)


def _is_strict_json_sibling_delimiter_tail(text: str, end: int) -> bool:
    """Whether a completed strict JSON sibling item at `end` is followed by
    a clean sibling delimiter."""
    n = len(text)
    i = _skip_hspace(text, end)
    if i >= n or text[i] in "\r\n,":
        return True
    ch = text[i]
    if ch in ")]}>":
        k = i
        while k < n and text[k] in (")", "]", "}", ">"):
            k += 1
        after = _skip_hspace(text, k)
        return (
            after >= n
            or text[after] in "\r\n,"
            or (text[after] in "\"'" and _is_json_any_quote_tail(text, after))
        )
    if ch in "\"'":
        return _is_json_any_quote_tail(text, i)
    return False


def _is_strict_json_sibling_prefix(
    text: str,
    pos: int,
    query_field: bool,
    following_key_plain_only: bool,
    memo: _QuoteCloserMemo,
) -> bool:
    """Whether `pos` opens one complete strict JSON sibling item followed by a
    clean sibling delimiter (list-continuation callers preserve later fields)."""
    end = _strict_json_sibling_item_end(
        text, pos, query_field, following_key_plain_only, "representation", memo
    )
    if end is None:
        return False
    return _is_strict_json_sibling_delimiter_tail(text, end)


def _is_clean_unquoted_logfmt_tail(
    text: str, pos: int, query_field: bool, memo: _QuoteCloserMemo
) -> bool:
    """Whether unquoted logfmt fields end at a real record/container tail."""
    if not _is_non_anchor_logfmt_field_at(text, pos):
        return False
    n = len(text)
    i = pos
    tail_only = False
    while i < n:
        ch = text[i]
        if ch in "\r\n":
            return True
        if ch == "&":
            next_pos = _skip_hspace(text, i + 1)
            if next_pos >= n or text[next_pos] in "\r\n":
                return True
            if _is_non_anchor_logfmt_field_at(text, next_pos):
                i = next_pos
                tail_only = False
                continue
            return _is_strict_structural_quoted_tail_boundary(
                text, i, query_field, _ANCHORS_NONE, _AnchorScanMemo()
            )
        if ch in ")]}>":
            return _is_strict_structural_quoted_tail_boundary(
                text, i, query_field, _ANCHORS_NONE, _AnchorScanMemo()
            )
        if ch in "\"'":
            return (
                i + 1 >= n
                or text[i + 1] in "\r\n"
                or _is_json_outer_quote_closer(text, i, memo)
            )
        if ch == "\\":
            return False
        if ch in ",;":
            if tail_only:
                return False
            next_pos = _skip_hspace(text, i + 1)
            if next_pos >= n or text[next_pos] in "\r\n":
                return True
            if not _is_non_anchor_logfmt_field_at(text, next_pos):
                return False
            i = next_pos
            continue
        if ch.isspace():
            next_pos = i + 1
            while next_pos < n and text[next_pos].isspace():
                if text[next_pos] in "\r\n":
                    return True
                next_pos += 1
            if next_pos >= n or text[next_pos] in "\r\n":
                return True
            tail_only = not _is_non_anchor_logfmt_field_at(text, next_pos)
            i = next_pos
            continue
        if tail_only:
            return False
        i += 1
    return True


def _is_strict_json_sibling_sequence(
    text: str,
    pos: int,
    query_field: bool,
    following_key_plain_only: bool,
    quoted_key_members: str,
    memo: _QuoteCloserMemo,
    *,
    allow_logfmt_tail: bool = True,
    allow_escaped_ws: bool = False,
) -> bool:
    """Whether `pos` opens a complete remaining strict JSON sibling sequence
    and clean record/container tail. Commas and enclosing quotes are consumed
    as structure, never as proof that the remaining bytes are safe."""
    end = _strict_json_sibling_item_end(
        text,
        pos,
        query_field,
        following_key_plain_only,
        quoted_key_members,
        memo,
        allow_escaped_ws=allow_escaped_ws,
    )
    if end is None:
        return False
    return _is_strict_json_sibling_sequence_tail(
        text,
        end,
        query_field,
        following_key_plain_only,
        quoted_key_members,
        memo,
        allow_logfmt_tail=allow_logfmt_tail,
        allow_escaped_ws=allow_escaped_ws,
    )


def _is_strict_json_sibling_sequence_tail(
    text: str,
    end: int,
    query_field: bool,
    following_key_plain_only: bool,
    quoted_key_members: str,
    memo: _QuoteCloserMemo,
    *,
    allow_logfmt_tail: bool = True,
    allow_escaped_ws: bool = False,
    independent_tail_end: list[int] | None = None,
) -> bool:
    """Validate the sibling sequence after one parsed item ending at `end`."""
    n = len(text)
    while True:
        while True:
            i = _skip_json_ws(text, end, allow_escaped_ws)
            if i >= n or text[i] in "\r\n":
                return True
            ch = text[i]
            if ch == ",":
                nxt = _skip_json_ws(text, i + 1, allow_escaped_ws)
                if nxt >= n or text[nxt] in "\r\n":
                    return True
                if allow_logfmt_tail and _is_non_anchor_logfmt_field_at(text, nxt):
                    return _is_clean_unquoted_logfmt_tail(text, nxt, query_field, memo)
                at = nxt
                break
            if ch == "&":
                next_pos = _skip_json_ws(text, i + 1, allow_escaped_ws)
                if next_pos >= n or text[next_pos] in "\r\n":
                    return True
                if allow_logfmt_tail and _is_non_anchor_logfmt_field_at(text, next_pos):
                    return _is_clean_unquoted_logfmt_tail(
                        text, next_pos, query_field, memo
                    )
                return _is_strict_structural_quoted_tail_boundary(
                    text, i, query_field, _ANCHORS_NONE, _AnchorScanMemo()
                )
            if ch == ";":
                nxt = _skip_json_ws(text, i + 1, allow_escaped_ws)
                return (
                    nxt >= n
                    or text[nxt] in "\r\n"
                    or (
                        allow_logfmt_tail
                        and _is_clean_unquoted_logfmt_tail(text, nxt, query_field, memo)
                    )
                )
            if ch in ")]}>":
                k = i
                while k < n and text[k] in ")]}>":
                    k += 1
                after = _skip_json_ws(text, k, allow_escaped_ws)
                if after >= n or text[after] in "\r\n":
                    return True
                after_ch = text[after]
                if independent_tail_end is not None and after_ch not in ",;&":
                    if after_ch in "\"'":
                        string_end = _wrapper_json_string_end_with_stride(
                            text, after, after_ch, 0, 1
                        )
                        independent = string_end is not None and (
                            text[_skip_json_ws(text, string_end, allow_escaped_ws) :][:1]
                            != ":"
                        )
                    elif after_ch == "\\":
                        independent = False
                    else:
                        independent = not _is_strict_nonempty_eq_field_at(text, after)
                    if independent:
                        independent_tail_end.append(k)
                        return True
                if after_ch in ",;":
                    end = after
                    continue
                if after_ch in "\"'":
                    end = after + 1
                    continue
                if after_ch == "&":
                    end = after
                    continue
                if after_ch == "\\":
                    return _is_strict_structural_quoted_tail_boundary(
                        text,
                        after,
                        query_field,
                        _ANCHORS_NONE,
                        _AnchorScanMemo(),
                    )
                return allow_logfmt_tail and _is_clean_unquoted_logfmt_tail(
                    text, after, query_field, memo
                )
            if ch in "\"'":
                end = i + 1
                continue
            if allow_logfmt_tail and i > end and _is_non_anchor_logfmt_field_at(text, i):
                return _is_clean_unquoted_logfmt_tail(text, i, query_field, memo)
            return _is_strict_structural_quoted_tail_boundary(
                text,
                i,
                query_field,
                _ANCHORS_NONE,
                _AnchorScanMemo(),
            )
        end = _strict_json_sibling_item_end(
            text,
            at,
            query_field,
            following_key_plain_only,
            quoted_key_members,
            memo,
            allow_escaped_ws=allow_escaped_ws,
        )
        if end is None:
            return False


def _resolve_following_quoted_key(
    text: str,
    key_start: int,
    bare_kind: str | bool,
    memo: _AnchorScanMemo,
) -> bool:
    """Settle a following-quoted-key chain iteratively."""
    bare_kind = _coerce_bare_kind(bare_kind)
    query_field = _bare_query_field(bare_kind)
    qc = memo.quote_closer
    previous_lookahead = qc.in_following_key_lookahead
    previous_tail_only = qc.object_value_tail_only
    anchors = _ANCHORS_NONE
    n = len(text)
    awaiting: list[tuple] = []
    scan = _FollowingQuotedKeyScan(text, key_start)
    task: tuple | None = ("key", scan) if scan.valid else None
    resolved: bool | None = None
    answer = False
    while True:
        if resolved is not None:
            result = resolved
            resolved = None
            if not awaiting:
                answer = result
                break
            frame = awaiting.pop()
            kind = frame[0]
            if kind == "key":
                scan = frame[1]
                if result:
                    resolved = True
                else:
                    value = scan.next_value()
                    if value is not None:
                        awaiting.append(frame)
                        task = ("value", value)
                    else:
                        resolved = False
            elif kind == "value":
                closer_end = frame[1]
                ok = result
                if not ok and text[closer_end : closer_end + 1] == ",":
                    next_frame = _quote_frame_at(text, closer_end + 1)
                    if next_frame is not None:
                        ok = (
                            _following_quoted_key_value_start(
                                text, closer_end + 1 + next_frame[1]
                            )
                            is not None
                        )
                resolved = ok
            elif kind == "tail_leaf":
                if result:
                    resolved = True
                else:
                    fb = frame[1]
                    pos = frame[2]
                    if fb == "anchor":
                        resolved = _is_anchor_at(
                            text, pos, anchors, query_field, memo
                        )
                    elif fb == "field":
                        resolved = _is_strict_field_or_delegable_anchor_at(
                            text, pos, anchors, query_field, memo
                        )
                    else:
                        resolved = _is_anchor_at(
                            text, pos, anchors, query_field, memo
                        ) or _is_anchor_separator_at(
                            text, pos, anchors, query_field, memo
                        )
            else:
                walker = frame[1]
                progress = walker.resume(result, memo)
                if progress[0] == "stop":
                    resolved = progress[1] == "clean"
                else:
                    awaiting.append(("walker", walker))
                    task = ("key", _FollowingQuotedKeyScan(text, progress[1]))
            continue
        if task is None:
            answer = False
            break
        current = task
        task = None
        ckind = current[0]
        if ckind == "key":
            scan = current[1]
            value = scan.next_value()
            if value is not None:
                awaiting.append(("key", scan))
                task = ("value", value)
            else:
                resolved = False
        elif ckind == "value":
            value = current[1]
            value_frame = _quote_frame_at(text, value)
            if value_frame is None:
                resolved = True
                continue
            (value_escaped, value_quote), value_len = value_frame
            value_kind = "escaped_quoted" if value_escaped else "quoted"
            m = memo.quote_closer
            m.in_following_key_lookahead = True
            m.object_value_tail_only = True
            closer = m.find(
                text, value + value_len, value_kind, value_quote, query_field
            )
            m.in_following_key_lookahead = True
            m.object_value_tail_only = False
            if closer is None:
                resolved = False
                continue
            closer_end = closer + _auth_frame_closer_len(value_kind)
            awaiting.append(("value", closer_end))
            task = ("tail", closer_end)
        elif ckind == "tail":
            closer_end = current[1]
            ch = text[closer_end] if closer_end < n else None
            if ch is None:
                resolved = True
            elif ch in ",;":
                landing, at = _record_tail_landing(
                    text, closer_end, query_field, memo
                )
                if landing == "clean":
                    resolved = True
                elif landing == "continue":
                    awaiting.append(("tail_leaf", "anchor", closer_end + 1))
                    task = (
                        "walker",
                        _FrameRunWalker(
                            text, at, True, query_field, anchors, None,
                            _FrameRunScanState(),
                        ),
                    )
                else:
                    resolved = _is_anchor_at(
                        text, closer_end + 1, anchors, query_field, memo
                    )
            elif ch == "&":
                if query_field:
                    resolved = True
                else:
                    landing, at = _record_tail_landing(
                        text, closer_end, query_field, memo
                    )
                    if landing == "clean":
                        resolved = True
                    elif landing == "continue":
                        awaiting.append(
                            ("tail_leaf", "field", closer_end + 1)
                        )
                        task = (
                            "walker",
                            _FrameRunWalker(
                                text, at, True, query_field, anchors, None,
                                _FrameRunScanState(),
                            ),
                        )
                    else:
                        resolved = _is_strict_field_or_delegable_anchor_at(
                            text, closer_end + 1, anchors, query_field, memo
                        )
            elif ch in ")]}>":
                resolved = (
                    _strict_frame_run_glued_content_start(
                        text, closer_end, query_field, anchors, memo
                    )
                    is None
                )
            elif ch in "\"'":
                resolved = False
            elif ch == "\\":
                nxt = text[closer_end + 1 : closer_end + 2]
                if nxt == "" or nxt in "\r\nnr":
                    resolved = True
                elif nxt == "t":
                    resolved = _is_anchor_at(
                        text, closer_end + 2, anchors, query_field, memo
                    )
                else:
                    resolved = False
            elif ch.isspace():
                landing, at = _whitespace_tail_landing(
                    text,
                    closer_end,
                    bare_kind,
                    anchors,
                    memo,
                )
                if landing == "clean":
                    resolved = True
                elif landing == "continue":
                    awaiting.append(("tail_leaf", "whitespace", closer_end))
                    task = (
                        "walker",
                        _FrameRunWalker(
                            text, at, True, query_field, anchors, None,
                            _FrameRunScanState(),
                        ),
                    )
                else:
                    resolved = _is_anchor_at(
                        text, closer_end, anchors, query_field, memo
                    ) or _is_anchor_separator_at(
                        text, closer_end, anchors, query_field, memo
                    )
            else:
                resolved = _is_anchor_at(
                    text, closer_end, anchors, query_field, memo
                ) or _is_anchor_separator_at(
                    text, closer_end, anchors, query_field, memo
                )
        else:
            walker = current[1]
            progress = walker.step(memo)
            if progress[0] == "stop":
                resolved = progress[1] == "clean"
            else:
                awaiting.append(("walker", walker))
                task = ("key", _FollowingQuotedKeyScan(text, progress[1]))
    memo.quote_closer.in_following_key_lookahead = previous_lookahead
    memo.quote_closer.object_value_tail_only = previous_tail_only
    return answer


def _is_complete_following_quoted_key(
    text: str,
    key_start: int,
    query_field: bool,
    memo: _QuoteCloserMemo | _AnchorScanMemo | None = None,
) -> bool:
    """Whether `key_start` opens a quoted key whose value is either unquoted or
    a complete closed quote at a clean tail boundary (or before another compact
    quoted key `,\"k\":`)."""
    if isinstance(memo, _AnchorScanMemo):
        return _resolve_following_quoted_key(text, key_start, query_field, memo)
    anchor_memo = _AnchorScanMemo()
    if memo is not None:
        anchor_memo.quote_closer.in_following_key_lookahead = (
            memo.in_following_key_lookahead
        )
        anchor_memo.quote_closer.object_value_tail_only = (
            memo.object_value_tail_only
        )
    result = _resolve_following_quoted_key(
        text, key_start, query_field, anchor_memo
    )
    if memo is not None:
        memo.in_following_key_lookahead = (
            anchor_memo.quote_closer.in_following_key_lookahead
        )
        memo.object_value_tail_only = (
            anchor_memo.quote_closer.object_value_tail_only
        )
    return result


def _is_strict_outer_quote_closer(
    text: str,
    after_quote: int,
    query_field: bool,
    memo: _AnchorScanMemo,
    anchors: _PreservedAnchors,
) -> bool:
    """Whether a quote immediately before `after_quote` cleanly closes an outer
    frame (such as an embedded JSON or repr string)."""
    return _is_strict_outer_quote_closer_with_kind(
        text,
        after_quote,
        _bare_kind_from_query_field(query_field),
        memo,
        anchors,
    )


def _is_strict_outer_quote_closer_with_kind(
    text: str,
    after_quote: int,
    bare_kind: str,
    memo: _AnchorScanMemo,
    anchors: _PreservedAnchors,
) -> bool:
    if _is_strict_known_scheme_quoted_tail_boundary(
        text, after_quote, bare_kind, anchors, memo
    ):
        return True
    if text[after_quote : after_quote + 1] in (",", ";"):
        return _is_following_json_sibling(
            text,
            after_quote + 1,
            _bare_query_field(bare_kind),
            False,
            memo.quote_closer,
            True,
        )
    at = after_quote
    while text[at : at + 1] in (")", "]", "}"):
        at += 1
    at = _skip_hspace(text, at)
    return text[at : at + 1] == "," and _is_following_json_sibling(
        text,
        at + 1,
        _bare_query_field(bare_kind),
        False,
        memo.quote_closer,
        True,
    )


def _matches_wrapper_closer_end(
    text: str,
    at: int,
    wrapper: _QuoteFrame,
    query_field: bool,
    memo: _QuoteCloserMemo,
) -> int | None:
    """The offset just past a canonical closing delimiter of the outer wrapper
    quote `wrapper` starting at `at`, or `None`."""
    n = len(text)
    escaped, quote = wrapper
    # Match only a maximal run's first backslash, or a genuinely unescaped
    # quote. Suffix matches misread content and rescan long runs quadratically.
    if at > 0 and text[at - 1] == "\\":
        return None
    if not escaped:
        if at < n and text[at] == quote:
            return at + 1
        if at >= n or text[at] != "\\":
            return None
        end = at
        while end < n and text[end] == "\\":
            end += 1
        slashes = end - at
        if (
            slashes >= 2
            and slashes % 2 == 0
            and end < n
            and text[end] == quote
            and _classify_even_quote_suffix(text, end, quote, query_field, memo)
            == "close"
        ):
            return end + 1
        return None
    if at >= n or text[at] != "\\":
        return None
    end = at
    while end < n and text[end] == "\\":
        end += 1
    slashes = end - at
    if end < n and text[end] == quote and slashes % 4 == 1:
        return end + 1
    return None


def _matches_wrapper_closer_at(
    text: str,
    at: int,
    wrapper: _QuoteFrame,
    query_field: bool,
    memo: _QuoteCloserMemo,
) -> bool:
    """Whether `at` starts the canonical closing delimiter of the outer
    wrapper quote `wrapper`."""
    return (
        _matches_wrapper_closer_end(text, at, wrapper, query_field, memo)
        is not None
    )


def _matches_clean_wrapper_closer_at(
    text: str,
    at: int,
    wrapper: _QuoteFrame,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether a matched wrapper closer at `at` is followed by a clean outer
    boundary."""
    end = _matches_wrapper_closer_end(
        text, at, wrapper, query_field, memo.quote_closer
    )
    if end is None:
        return False
    return _is_strict_outer_quote_closer(
        text, end, query_field, memo, anchors
    ) or _is_json_outer_quote_closer(text, end - 1, memo.quote_closer)


def _is_comma_list_outer_quote_closer(
    text: str,
    after: int,
    frame: tuple[str, str],
    wrapper: _QuoteFrame | None,
    check_element_closer: bool,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether the quote frame opening at `nxt` is the outer closer of an
    enclosing wrapper rather than a list element."""
    n = len(text)
    skipped = _skip_hspace(text, after)
    if skipped >= n or text[skipped] in "\r\n":
        return True
    if wrapper is not None and _matches_clean_wrapper_closer_at(
        text, after, wrapper, query_field, anchors, memo
    ):
        return True
    if after >= n:
        return False

    # Match the Rust lookahead without mutating the caller's semantic flags.
    def has_element_closer() -> bool:
        if not check_element_closer:
            return False
        lookahead = _QuoteCloserMemo()
        lookahead.in_following_key_lookahead = (
            memo.quote_closer.in_following_key_lookahead
        )
        lookahead.object_value_tail_only = memo.quote_closer.object_value_tail_only
        return (
            _find_auth_quote_closer(
                text,
                after,
                frame[0],
                frame[1],
                query_field,
                lookahead,
            )
            is not None
        )

    ch = text[after]
    if ch in (")", "]", "}", ">"):
        return not has_element_closer() and (
            _strict_frame_run_glued_content_start(
                text, after, query_field, anchors, memo
            )
            is None
        )
    if ch in ",;":
        return not has_element_closer() and (
            _is_following_json_sibling(
                text,
                after + 1,
                query_field,
                False,
                memo.quote_closer,
                True,
            )
            or _is_clean_auth_record_tail(text, after, query_field, anchors, memo)
            or _is_anchor_at(text, after + 1, anchors, query_field, memo)
        )
    if ch == "&":
        return not has_element_closer() and (
            _is_clean_auth_record_tail(text, after, query_field, anchors, memo)
            or _is_strict_field_or_delegable_anchor_at(
                text, after + 1, anchors, query_field, memo
            )
        )
    if ch == "\\":
        if has_element_closer():
            return False
        escaped = text[after + 1 : after + 2]
        if escaped == "" or escaped in "nr\r\n":
            return True
        if escaped == "t":
            return _is_strict_field_or_delegable_anchor_at(
                text, after + 2, anchors, query_field, memo
            )
        return False
    if ch in " \t":
        field_start = _skip_hspace(text, after)
        return (
            wrapper is not None
            and wrapper[1] == frame[1]
            and not has_element_closer()
            and _is_non_anchor_logfmt_field_at(text, field_start)
        )
    return False


def _frame_run_scan(
    text: str,
    i: int,
    cross_whitespace: bool,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    context: _StrictFrameContext | None,
) -> tuple[str, int]:
    """Walk a structural frame-punctuation run starting at `i` and return
    `("content", i)` for the first credential-content byte or
    `("clean", end)` for a clean tail boundary endpoint."""
    return _frame_run_scan_with_state(
        text,
        i,
        cross_whitespace,
        query_field,
        anchors,
        memo,
        context,
        _FrameRunScanState(),
    )


def _frame_run_quote_step(
    text: str,
    i: int,
    frame: tuple[str, str],
    value: int,
    initial_mode: bool,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> tuple:
    """Classify one quote frame encounter during a frame-run walk."""
    pair = _immediate_empty_quote_pair_at(text, i)
    if pair is not None:
        pair_frame, pair_len, closer_end = pair
        if initial_mode:
            if _is_frame_json_outer_quote_closer(
                text,
                closer_end,
                pair_frame[0],
                pair_frame[1],
                memo.quote_closer,
            ):
                return ("stop", "clean", closer_end)
            return ("skip_pair", closer_end, i + pair_len)
        step, at = _classify_empty_quote_tail_step(
            text, closer_end, pair_frame, query_field, anchors, memo
        )
        if step == "clean":
            return ("stop", "clean", at)
        if step == "content":
            return ("stop", "content", at)
        if step == "continue_initial":
            return ("switch_initial", i, at)
        return ("reset_plain", at)
    step, at = _classify_non_immediate_quote_step(
        text, value, frame, query_field, anchors, memo
    )
    if step == "clean":
        return ("stop", "clean", i)
    if step == "dirty":
        return ("stop", "content", i)
    if step == "check_following":
        return ("check_following", i, at)
    return ("reset_plain", at)


class _FrameRunWalker:
    """Resumable frame-run walk that suspends on following-quoted-key checks."""

    def __init__(
        self,
        text: str,
        i: int,
        cross_whitespace: bool,
        query_field: bool,
        anchors: _PreservedAnchors,
        context: _StrictFrameContext | None,
        state: _FrameRunScanState,
    ) -> None:
        self.text = text
        self.n = len(text)
        self.query_field = query_field
        self.anchors = anchors
        self.cross_whitespace = cross_whitespace
        self.i = i
        self.state = state
        self.initial = (
            context
            if context is not None and context.role == _ROLE_INITIAL
            else None
        )
        self.frame_start = self.initial.frame_start if self.initial is not None else i
        self.after_comma = False
        self.separated = False
        self.ows_after_last = False
        self.switched_from_plain = False
        self.last_empty_quote: tuple[int, int] | None = None
        self.pending: tuple[str, int] | None = None
        self.skip_check_at: int | None = None

    def reset_plain(self, from_pos: int) -> None:
        self.initial = None
        self.frame_start = from_pos
        self.state.reset()
        self.after_comma = False
        self.separated = False
        self.ows_after_last = False
        self.switched_from_plain = False
        self.last_empty_quote = None
        self.i = from_pos

    def switch_initial(self, pair_quote: int, closer_end: int) -> None:
        self.initial = _StrictFrameContext(
            frame_start=self.frame_start,
            role=_ROLE_INITIAL,
            comma_blocks_eq=False,
        )
        self.state.reset()
        self.after_comma = False
        self.separated = False
        self.ows_after_last = False
        self.switched_from_plain = True
        self.last_empty_quote = (pair_quote, closer_end)
        self.i = closer_end

    def content_pos(self, at: int) -> int:
        if self.switched_from_plain and self.last_empty_quote is not None:
            return self.last_empty_quote[0]
        return at

    def run_to_stop(self, memo: _AnchorScanMemo) -> tuple[str, int]:
        progress = self.step(memo)
        while True:
            if progress[0] == "stop":
                return (progress[1], progress[2])
            answer = _resolve_following_quoted_key(
                self.text, progress[1], self.query_field, memo
            )
            progress = self.resume(answer, memo)

    def resume(self, answer: bool, memo: _AnchorScanMemo) -> tuple:
        if self.pending is None:
            return ("stop", "content", self.i)
        kind, quote_pos = self.pending
        self.pending = None
        if kind == "quote_after_comma":
            if answer:
                return ("stop", "clean", quote_pos)
            self.i = quote_pos
            self.skip_check_at = quote_pos
            return self.step(memo)
        return ("stop", "clean" if answer else "content", quote_pos)

    def _apply_quote_step(self, step: tuple) -> tuple | None:
        if step[0] == "stop":
            return (step[1], step[2])
        if step[0] == "skip_pair":
            if self.switched_from_plain:
                self.last_empty_quote = (self.i, step[1])
            self.i = step[2]
            self.ows_after_last = False
            return None
        if step[0] == "switch_initial":
            self.switch_initial(step[1], step[2])
            return None
        self.reset_plain(step[1])
        return None

    def step(self, memo: _AnchorScanMemo) -> tuple:
        text = self.text
        n = self.n
        query_field = self.query_field
        anchors = self.anchors
        cross_whitespace = self.cross_whitespace
        while True:
            i = self.i
            if self.skip_check_at is not None and self.skip_check_at != i:
                self.skip_check_at = None
            if i >= n:
                return ("stop", "clean", i)
            ch = text[i]
            if ch in "\r\n":
                return ("stop", "clean", i)
            if ch.isspace():
                if not cross_whitespace:
                    return ("stop", "clean", i)
                self.i = _skip_python_non_eol_space(text, i + 1)
                self.separated = True
                if self.initial is not None:
                    self.ows_after_last = True
                continue
            if ch in ",;:&)]}>":
                if ch == "&" and query_field:
                    return ("stop", "clean", i)
                if self.initial is not None:
                    if ch == "&":
                        self.state.amp_count += 1
                        self.ows_after_last = False
                    elif ch == ",":
                        self.after_comma = True
                        self.state.saw_comma = True
                        self.ows_after_last = False
                    elif ch in ";:":
                        self.ows_after_last = False
                    else:
                        if self.state.stack is None:
                            self.state.stack = _line_container_stack_at(
                                text, self.initial.frame_start
                            )
                        kind = _BRACKET_CLOSERS[ch]
                        if (
                            self.state.stack
                            and self.state.stack[-1][0] == kind
                            and self.state.stack[-1][1] == _BRACKET_CLEAN
                        ):
                            self.state.stack.pop()
                            self.state.saw_matched_closer = True
                        else:
                            self.state.all_closers_matched = False
                        self.ows_after_last = False
                else:
                    if ch == ",":
                        self.after_comma = True
                    if ch == "&":
                        self.separated = True
                self.i += 1
                continue
            if ch in "\"'":
                if cross_whitespace:
                    frame = ("quoted", ch)
                    value = i + 1
                    if self.after_comma and self.skip_check_at != i:
                        self.pending = ("quote_after_comma", i)
                        return ("pending", value)
                    self.skip_check_at = None
                    step = _frame_run_quote_step(
                        text,
                        i,
                        frame,
                        value,
                        self.initial is not None,
                        query_field,
                        anchors,
                        memo,
                    )
                    if step[0] == "check_following":
                        self.pending = ("non_immediate", step[1])
                        return ("pending", step[2])
                    stop = self._apply_quote_step(step)
                    if stop is not None:
                        return ("stop", stop[0], stop[1])
                    continue
                self.i += 1
                continue
            if ch == "\\":
                if (
                    cross_whitespace
                    and self.initial is not None
                    and (pair := _immediate_empty_quote_pair_at(text, i)) is not None
                    and not _is_frame_json_outer_quote_closer(
                        text,
                        pair[2],
                        pair[0][0],
                        pair[0][1],
                        memo.quote_closer,
                    )
                ):
                    if self.switched_from_plain:
                        self.last_empty_quote = (i, pair[2])
                    self.i += pair[1]
                    self.ows_after_last = False
                    continue
                if cross_whitespace:
                    qf = _auth_param_quote_frame(text, i)
                    if qf is not None:
                        frame, open_len = qf
                        value = i + open_len
                        if self.after_comma and self.skip_check_at != i:
                            self.pending = ("quote_after_comma", i)
                            return ("pending", value)
                        self.skip_check_at = None
                        step = _frame_run_quote_step(
                            text,
                            i,
                            frame,
                            value,
                            self.initial is not None,
                            query_field,
                            anchors,
                            memo,
                        )
                        if step[0] == "check_following":
                            self.pending = ("non_immediate", step[1])
                            return ("pending", step[2])
                        stop = self._apply_quote_step(step)
                        if stop is not None:
                            return ("stop", stop[0], stop[1])
                        continue
                following = text[i + 1 : i + 2]
                if following in ("", "n", "r") or (
                    following == "t"
                    and _is_anchor_at(text, i + 2, anchors, query_field, memo)
                ):
                    return ("stop", "clean", i)
            if _is_anchor_separator_at(text, i, anchors, query_field, memo):
                return ("stop", "clean", i)
            if not cross_whitespace:
                if not ch.isspace() and not _is_strict_field_or_delegable_anchor_at(
                    text, i, anchors, query_field, memo
                ):
                    return ("stop", "content", i)
                return ("stop", "clean", i)
            if _is_anchor_at(text, i, anchors, query_field, memo):
                return ("stop", "clean", i)
            if self.initial is not None:
                if _is_strict_field_or_delegable_anchor_at(
                    text, i, anchors, query_field, memo
                ):
                    if (
                        self.ows_after_last
                        and self.state.all_closers_matched
                        and self.state.amp_count <= 1
                        and not (
                            self.initial.comma_blocks_eq
                            and self.state.saw_comma
                            and not self.state.saw_matched_closer
                        )
                    ):
                        return ("stop", "clean", i)
                    return ("stop", "content", self.content_pos(i))
                return ("stop", "content", i)
            if self.separated and _is_strict_field_or_delegable_anchor_at(
                text, i, anchors, query_field, memo
            ):
                return ("stop", "clean", i)
            return ("stop", "content", i)


def _frame_run_scan_with_state(
    text: str,
    i: int,
    cross_whitespace: bool,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    context: _StrictFrameContext | None,
    state: _FrameRunScanState,
) -> tuple[str, int]:
    walker = _FrameRunWalker(
        text, i, cross_whitespace, query_field, anchors, context, state
    )
    return walker.run_to_stop(memo)


def _frame_run_content_start(
    text: str,
    i: int,
    cross_whitespace: bool,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    context: _StrictFrameContext | None,
) -> int | None:
    kind, at = _frame_run_scan(
        text, i, cross_whitespace, query_field, anchors, memo, context
    )
    return at if kind == "content" else None


def _strict_frame_run_glued_content_start(
    text: str,
    i: int,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> int | None:
    """The non-whitespace credential content glued directly to frame
    punctuation."""
    return _frame_run_content_start(
        text, i, False, query_field, anchors, memo, None
    )


def _strict_outer_frame_content_start(
    text: str,
    pos: int,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    context: _StrictFrameContext | None,
) -> int | None:
    """The first credential-content byte in the tail of a leading outer
    frame, or `None` when the tail terminates cleanly."""
    return _frame_run_content_start(
        text, pos, True, query_field, anchors, memo, context
    )


def _immediate_empty_frame_closer_len(
    text: str, value: int, frame: tuple[str, str]
) -> int | None:
    kind, quote = frame
    n = len(text)
    if kind == "quoted":
        matches = value < n and text[value] == quote
    elif kind == "escaped_quoted":
        matches = text[value : value + 2] == "\\" + quote
    elif kind == "double_escaped_quoted":
        matches = text[value : value + 3] == "\\\\" + quote
    else:
        matches = False
    return _auth_frame_closer_len(kind) if matches else None


def _is_empty_auth_anchor_value(
    text: str,
    candidate: _AnchorCandidate,
    anchors: _PreservedAnchors = _ANCHORS_NONE,
    memo: _AnchorScanMemo | None = None,
) -> bool:
    """Whether an auth/API-key anchor has no credential before its own tail."""
    if candidate.delimiter is None:
        return False
    (
        frame,
        val_start,
        _raw_value_start,
        _key_had_closing_quote,
        empty_wrapper_closer,
        _enclosing_wrapper,
    ) = _auth_value_frame_at(text, candidate.start, candidate.delimiter, False, memo)
    if empty_wrapper_closer:
        bare_kind = _bare_frame_kind_at(text, candidate.start, candidate.delimiter, False)
        outcome, resolved_frame, resolved_start, _wrapper = (
            _adjacent_wrapper_ownership(
                text,
                val_start,
                frame,
                candidate.start,
                _bare_query_field(bare_kind),
                anchors,
                memo if memo is not None else _AnchorScanMemo(),
            )
        )
        if outcome == "clean_empty":
            return True
        frame, val_start = resolved_frame, resolved_start
    cred_start = val_start
    if candidate.family == "auth_strict":
        separator = _known_scheme_separator(text, val_start)
        if separator is not None:
            cred_start = separator[1]
    if cred_start >= len(text) or text[cred_start] in "\r\n":
        return True
    kind, quote = frame
    if kind == "bare":
        quote_frame = _auth_param_quote_frame(text, cred_start)
        if quote_frame is None:
            return False
        quoted_frame, open_len = quote_frame
        return (
            _immediate_empty_frame_closer_len(
                text, cred_start + open_len, quoted_frame
            )
            is not None
        )
    if kind in ("quoted", "wrapper_quoted"):
        return text[cred_start : cred_start + 1] == quote
    if kind == "escaped_quoted":
        return text[cred_start : cred_start + 2] == "\\" + quote
    return text[cred_start : cred_start + 3] == "\\\\" + quote


def _adjacent_wrapper_ownership(
    text: str,
    value_start: int,
    frame: tuple[str, str],
    frame_start: int,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> tuple[str, tuple[str, str], int, _QuoteFrame | None]:
    """Classify an immediately-after-delimiter quote matching the adjacent
    wrapper: `clean_empty` or the `glued` value opener it becomes."""
    after_close = value_start + _auth_frame_closer_len(frame[0])
    if _is_clean_wrapper_empty_closer_tail(
        text, after_close, frame_start, frame, query_field, anchors, memo
    ):
        return ("clean_empty", frame, value_start, None)
    kind, quote = frame
    if kind == "wrapper_quoted":
        return ("glued", ("quoted", quote), after_close, (False, quote))
    if kind == "escaped_quoted":
        return ("glued", ("escaped_quoted", quote), after_close, (True, quote))
    return ("glued", frame, after_close, None)


def _is_clean_wrapper_empty_closer_tail(
    text: str,
    after_close: int,
    frame_start: int,
    frame: tuple[str, str],
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether an immediately closed wrapper quote leaves a clean tail."""
    n = len(text)
    if after_close >= n or text[after_close] in "\r\n \t":
        return True
    if _is_strict_outer_quote_closer(
        text, after_close, query_field, memo, anchors
    ):
        return True
    candidate = _classify_anchor_at(text, after_close)
    if candidate is not None:
        if candidate.family == "cookie":
            active = anchors.cookie
        elif candidate.family == "oauth":
            active = anchors.oauth
        elif candidate.family == "auth_strict":
            active = anchors.auth_strict
        elif candidate.family == "api_key":
            active = anchors.api_key
        else:
            active = True
        if (
            active
            and candidate.family in ("auth_strict", "api_key")
            and _is_empty_auth_anchor_value(text, candidate, anchors, memo)
        ):
            return True
        if _is_delegable_anchor_at(text, candidate, anchors, query_field, memo):
            return True
    kind, quote = frame
    if kind == "wrapper_quoted":
        closer = quote
    elif kind == "escaped_quoted":
        closer = "\\" + quote
    else:
        return False
    if not text.startswith(closer, after_close):
        return False
    doubled_end = after_close + len(closer)
    if text[doubled_end : doubled_end + 1] == "&":
        wrapper = (kind == "escaped_quoted", quote)
        return _is_clean_immediate_empty_amp_tail(
            text,
            doubled_end,
            frame_start,
            query_field,
            anchors,
            memo,
            enclosing_wrapper=wrapper,
        )
    return (
        doubled_end >= n
        or text[doubled_end] in "\r\n"
        or _is_strict_outer_quote_closer(text, doubled_end, query_field, memo, anchors)
    )


def _reclassify_glued_empty_wrapper_frame(
    text: str,
    value_start: int,
    frame_start: int,
    frame: tuple[str, str],
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> tuple[tuple[str, str], int, bool, _QuoteFrame | None]:
    """Reclassify an empty wrapper quote that glues content into a bare value."""
    query_field = _bare_query_field(bare_kind)
    outcome, _resolved, _resolved_start, wrapper = _adjacent_wrapper_ownership(
        text, value_start, frame, frame_start, query_field, anchors, memo
    )
    if outcome == "clean_empty":
        return frame, value_start, True, None
    return ("bare", "=" if query_field else ":"), value_start, False, wrapper


def _wrapper_rejected_run_end(
    text: str,
    after: int,
    bare_kind: str | bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> int | None:
    """Return the content position a rejected wrapper closer's structural tail
    reaches, so the clamp walk jumps there instead of rescanning it."""
    bare_kind = _coerce_bare_kind(bare_kind)
    query_field = _bare_query_field(bare_kind)
    n = len(text)
    if after >= n:
        return None
    ch = text[after]
    if ch in ",;&":
        landing, at = _record_tail_landing(text, after, query_field, memo)
    elif ch.isspace():
        landing, at = _whitespace_tail_landing(
            text, after, bare_kind, anchors, memo
        )
    else:
        return None
    if landing == "continue":
        kind, end = _frame_run_scan(text, at, True, query_field, anchors, memo, None)
        return end if kind == "content" or kind == "clean" else None
    return None


def _wrapper_closer_is_strong(
    text: str,
    quote_pos: int,
    quote: str,
    wrapper_slashes: int,
    memo: _QuoteCloserMemo,
) -> bool:
    if _is_json_outer_quote_closer(
        text, quote_pos, memo
    ) or _wrapper_json_outer_closer_at(text, quote_pos, quote, wrapper_slashes):
        return True
    n = len(text)
    at = quote_pos + 1
    arity = wrapper_slashes
    crossed_closers = False
    while True:
        if at >= n or text[at] in "\r\n":
            return not crossed_closers
        if text[at] not in ("\\", quote):
            if text[at] not in "}])":
                return False
            crossed_closers = True
            while at < n and text[at] in "}])":
                at += 1
            at = _skip_serialized_json_ws(text, at, arity)
            continue
        crossed_closers = False
        run_end = at
        while run_end < n and text[run_end] == "\\":
            run_end += 1
        if run_end >= n or text[run_end] != quote:
            return False
        marker_arity = run_end - at
        if marker_arity >= arity:
            return False
        if marker_arity < 2:
            if _is_json_outer_quote_closer(text, run_end, memo):
                return True
        elif _wrapper_json_outer_closer_at(text, run_end, quote, marker_arity):
            return True
        at = run_end + 1
        arity = marker_arity


def _serialized_outer_quote_run_start(
    text: str, backslash_pos: int, floor: int, memo: _QuoteCloserMemo
) -> int | None:
    run_start = backslash_pos
    while run_start > floor and text[run_start - 1] == "\\":
        run_start -= 1
    quote_pos = backslash_pos
    while quote_pos < len(text) and text[quote_pos] == "\\":
        quote_pos += 1
    if quote_pos >= len(text) or text[quote_pos] not in "\"'":
        return None
    slashes = quote_pos - run_start
    if slashes % 2 == 0:
        return None
    if _wrapper_closer_is_strong(
        text, quote_pos, text[quote_pos], slashes, memo
    ):
        return run_start
    return None


def _clamp_wrapper_quote_end(
    text: str,
    scan_from: int,
    limit: int,
    wrapper: _QuoteFrame,
    frame_start: int,
    bare_kind: str | bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> int | None:
    """Clamp a value scanned inside a plain or escaped enclosing wrapper
    against the wrapper's own closing delimiter."""
    bare_kind = _coerce_bare_kind(bare_kind)
    query_field = _bare_query_field(bare_kind)
    escaped, wrapper_quote = wrapper
    limit = min(limit, len(text))
    if frame_start in memo.serialized_wrapper_arities:
        quote, wrapper_slashes = wrapper_quote, memo.serialized_wrapper_arities[frame_start]
    else:
        arity = _wrapper_arity(text, frame_start, wrapper)
        if arity is None:
            return None
        quote, wrapper_slashes = arity
    cursor = min(scan_from, limit)
    inner_open = False
    deferred_closer: int | None = None
    while cursor < limit:
        quote_pos = text.find(quote, cursor, limit)
        if quote_pos < 0:
            break
        run_start = quote_pos
        while run_start > 0 and text[run_start - 1] == "\\":
            run_start -= 1
        slashes = quote_pos - run_start
        if wrapper_slashes == 0 and slashes > 0:
            if slashes % 2 == 1:
                cursor = quote_pos + 1
                continue
            decision = _classify_even_quote_suffix(
                text, quote_pos, quote, query_field, memo.quote_closer
            )
            if decision == "close":
                after = quote_pos + 1
                if _is_strict_outer_quote_closer(
                    text, after, query_field, memo, anchors
                ) or _is_json_outer_quote_closer(text, quote_pos, memo.quote_closer):
                    return quote_pos
                run_end = _wrapper_rejected_run_end(
                    text, after, bare_kind, anchors, memo
                )
                if run_end is not None:
                    cursor = max(run_end, cursor + 1)
                    continue
                cursor = after
                continue
            if decision == "defer_safe":
                deferred_closer = quote_pos
                cursor = quote_pos + 1
                continue
            cursor = quote_pos + 1
            continue
        if slashes != wrapper_slashes:
            if slashes < wrapper_slashes:
                if slashes % 2 == 0:
                    if _is_json_outer_quote_closer(text, quote_pos, memo.quote_closer):
                        return quote_pos
                elif _wrapper_closer_is_strong(
                    text, quote_pos, quote, slashes, memo.quote_closer
                ):
                    return run_start
            if escaped and slashes > wrapper_slashes and slashes % 4 == 1:
                if _wrapper_closer_is_strong(
                    text, quote_pos, quote, wrapper_slashes, memo.quote_closer
                ):
                    return quote_pos - 1
                if _is_strict_outer_quote_closer(
                    text, quote_pos + 1, query_field, memo, anchors
                ):
                    if not inner_open or (
                        memo.anchor_probe_stop
                        and _is_anchor_at(text, quote_pos + 1, anchors, query_field, memo)
                    ):
                        return quote_pos - 1
                    deferred_closer = quote_pos - 1
                    inner_open = False
                    cursor = quote_pos + 1
                    continue
            cursor = quote_pos + 1
            continue
        after = quote_pos + 1
        if _wrapper_closer_is_strong(
            text, quote_pos, quote, wrapper_slashes, memo.quote_closer
        ):
            return run_start
        if _is_strict_outer_quote_closer(text, after, query_field, memo, anchors):
            if not inner_open or (
                memo.anchor_probe_stop
                and _is_anchor_at(text, after, anchors, query_field, memo)
            ):
                return run_start
            deferred_closer = run_start
            inner_open = False
            cursor = after
            continue
        if _starts_with_wrapper_delimiter(text, after, quote, wrapper_slashes):
            inner_open = not inner_open
            cursor = after
            continue
        inner_open = True
        run_end = _wrapper_rejected_run_end(text, after, bare_kind, anchors, memo)
        cursor = max(run_end, after) if run_end is not None else after
    return deferred_closer


def _is_clean_enclosing_wrapper_closer(
    text: str,
    closer_end: int,
    wrapper: _QuoteFrame,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether `closer_end` opens a clean enclosing wrapper closer."""
    escaped, quote = wrapper
    if not escaped:
        return text[closer_end : closer_end + 1] == quote and (
            _is_strict_outer_quote_closer(
                text, closer_end + 1, query_field, memo, anchors
            )
            or _is_json_outer_quote_closer(text, closer_end, memo.quote_closer)
        )
    return (
        text[closer_end : closer_end + 2] == "\\" + quote
        and (
            _is_strict_outer_quote_closer(
                text, closer_end + 2, query_field, memo, anchors
            )
            or _is_json_outer_quote_closer(
                text, closer_end + 1, memo.quote_closer
            )
            or _is_json_outer_quote_closer(
                text, closer_end + 2, memo.quote_closer
            )
        )
    )


def _clamp_enclosing_wrapper_end(
    text: str,
    value_start: int,
    frame_start: int,
    frame: tuple[str, str],
    end: int,
    bare_kind: str | bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    enclosing_wrapper: _QuoteFrame | None,
) -> int:
    bare_kind = _coerce_bare_kind(bare_kind)
    if enclosing_wrapper is None:
        return end
    line_limit = _wrapper_scan_limit(text, value_start)
    kind, quote = frame
    if kind == "wrapper_quoted":
        wrapper_derived = True
    elif kind == "escaped_quoted":
        wrapper_derived = (
            _value_derived_frame_open_len(text, value_start, kind, quote) is None
        )
    else:
        wrapper_derived = False
    limit = line_limit if wrapper_derived else min(end, line_limit)
    resolved = _clamp_wrapper_quote_end(
        text,
        value_start,
        limit,
        enclosing_wrapper,
        frame_start,
        bare_kind,
        anchors,
        memo,
    )
    return end if resolved is None else resolved


def _reclassified_empty_wrapper_anchor_span(
    text: str,
    value_start: int,
    wrapper: _QuoteFrame,
    frame_start: int,
    bare_kind: str | bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> tuple[int, int] | None:
    """Mask a reclassified empty wrapper without consuming its outer closer."""
    bare_kind = _coerce_bare_kind(bare_kind)
    escaped, _ = wrapper
    tail_start = value_start + (2 if escaped else 1)
    if _classify_anchor_at(text, tail_start) is None:
        return None
    limit = _wrapper_scan_limit(text, value_start)
    resolved = _clamp_wrapper_quote_end(
        text,
        value_start,
        limit,
        wrapper,
        frame_start,
        bare_kind,
        anchors,
        memo,
    )
    return _checked_auth_span(
        text, (value_start, limit if resolved is None else resolved)
    )


def _classify_empty_quote_tail_step(
    text: str,
    closer_end: int,
    frame: tuple[str, str],
    bare_kind: str | bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> tuple[str, int]:
    """Classify the tail after an immediate empty-quote pair without
    recursing into the frame-run scanner. Returns one of `("clean", end)`,
    `("content", pos)`, `("continue_initial", closer_end)`, or
    `("continue_plain", from)`."""
    bare_kind = _coerce_bare_kind(bare_kind)
    query_field = _bare_query_field(bare_kind)
    n = len(text)
    if not query_field and text[closer_end : closer_end + 1] == "&":
        return ("continue_initial", closer_end)
    if closer_end >= n:
        return ("clean", closer_end)
    ch = text[closer_end]
    kind, quote = frame
    if ch in ",;":
        landing, at = _record_tail_landing(text, closer_end, query_field, memo)
        if landing == "clean":
            return ("clean", at)
        if landing == "continue":
            return ("continue_plain", at)
        if _is_anchor_at(text, closer_end + 1, anchors, query_field, memo):
            return ("clean", closer_end)
        return ("content", closer_end)
    if ch == "&":
        return ("clean", closer_end)
    if ch in ")]}>":
        content = _strict_frame_run_glued_content_start(
            text, closer_end, query_field, anchors, memo
        )
        if content is not None:
            return ("content", content)
        return ("clean", closer_end)
    if ch in "\"'":
        if _is_frame_json_outer_quote_closer(
            text, closer_end, kind, quote, memo.quote_closer
        ):
            return ("clean", closer_end)
        return ("content", closer_end)
    if ch == "\\":
        nxt = text[closer_end + 1 : closer_end + 2]
        if nxt == "" or nxt in "\r\nnr":
            return ("clean", closer_end)
        if nxt == "t" and (
            bare_kind == _BARE_KIND_URI_QUERY
            or _is_anchor_at(
                text, closer_end + 2, anchors, query_field, memo
            )
        ):
            return ("clean", closer_end)
        return ("content", closer_end)
    if ch.isspace():
        landing, at = _whitespace_tail_landing(
            text,
            closer_end,
            bare_kind,
            anchors,
            memo,
        )
        if landing == "clean":
            return ("clean", at)
        if landing == "continue":
            return ("continue_plain", at)
        return ("content", closer_end)
    if _is_anchor_at(
        text, closer_end, anchors, query_field, memo
    ) or _is_anchor_separator_at(text, closer_end, anchors, query_field, memo):
        return ("clean", closer_end)
    return ("content", closer_end)


def _classify_non_immediate_quote_step(
    text: str,
    value: int,
    frame: tuple[str, str],
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> tuple[str, int]:
    """Classify a non-immediate quoted value as `("clean", 0)`,
    `("dirty", 0)`, or `("continue_plain", value)`."""
    kind, quote = frame
    escaped = kind == "escaped_quoted"
    double_escaped = kind == "double_escaped_quoted"
    desynced = (escaped or double_escaped) and value < len(text) and text[value] == quote
    if desynced:
        return ("dirty", 0)
    closer = _find_auth_quote_closer(
        text, value, kind, quote, query_field, memo.quote_closer
    )
    if closer is not None:
        content_free = all(
            c.isspace() or c in ",;:&)]}>" for c in text[value:closer]
        )
        closer_end = closer + _auth_frame_closer_len(kind)
        if content_free:
            return ("check_following", closer_end)
        return ("dirty", 0)
    if (
        _strict_frame_run_glued_content_start(text, value, query_field, anchors, memo)
        is not None
    ):
        return ("dirty", 0)
    end = _skip_python_non_eol_space(text, value)
    if end >= len(text) or text[end] in "\r\n":
        return ("clean", 0)
    if value < len(text) and text[value] in ",;:&)]}>":
        return ("continue_plain", value)
    return ("dirty", 0)


def _is_strict_empty_quote_tail_clean(
    text: str,
    closer_end: int,
    frame: tuple[str, str],
    frame_start: int,
    bare_kind: str | bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether an immediate empty-quote pair leaves a clean known-scheme tail."""
    bare_kind = _coerce_bare_kind(bare_kind)
    query_field = _bare_query_field(bare_kind)
    kind, at = _classify_empty_quote_tail_step(
        text, closer_end, frame, bare_kind, anchors, memo
    )
    if kind == "clean":
        return True
    if kind == "content":
        return False
    if kind == "continue_initial":
        context = _StrictFrameContext(
            frame_start=frame_start,
            role=_ROLE_INITIAL,
            comma_blocks_eq=False,
        )
        result = _frame_run_scan(text, at, True, query_field, anchors, memo, context)
        return result[0] == "clean"
    return _clean_structural_tail_from(text, at, query_field, anchors, memo) is not None


def _is_strict_known_scheme_quote_empty(
    text: str,
    value: int,
    frame: tuple[str, str],
    frame_start: int,
    bare_kind: str | bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether a quoted credential is empty. Escaped frames recognize their
    two-byte closer where a plain frame recognizes its quote; an unescaped
    matching quote is desynchronization, not an empty frame. An immediate
    closer is empty only at a clean tail boundary, never when secret material
    is glued directly to it. A closed nonempty value is an outer frame only
    when its supposed closer opens a following quoted key with a complete value.
    An unclosed value is
    empty only at a content-free record tail or outer delimiter; punctuation
    and field-like text can be quoted credential content."""
    bare_kind = _coerce_bare_kind(bare_kind)
    query_field = _bare_query_field(bare_kind)
    kind, quote = frame
    escaped = kind == "escaped_quoted"
    double_escaped = kind == "double_escaped_quoted"
    nested_empty = (
        escaped
        and value < len(text)
        and text[value] == "\\"
        and value + 1 < len(text)
        and text[value + 1] == quote
    ) or (
        double_escaped
        and value < len(text)
        and text[value] == "\\"
        and value + 1 < len(text)
        and text[value + 1] == "\\"
        and value + 2 < len(text)
        and text[value + 2] == quote
    )
    plain_empty = (
        not escaped and not double_escaped and value < len(text) and text[value] == quote
    )
    if nested_empty or plain_empty:
        end = value + _auth_frame_closer_len(kind)
        return _is_strict_empty_quote_tail_clean(
            text, end, frame, frame_start, bare_kind, anchors, memo
        )
    step, at = _classify_non_immediate_quote_step(
        text, value, frame, query_field, anchors, memo
    )
    if step == "clean":
        return True
    if step == "dirty":
        return False
    if step == "check_following":
        return _resolve_following_quoted_key(text, at, bare_kind, memo)
    return (
        _strict_outer_frame_content_start(
            text, at, query_field, anchors, memo, None
        )
        is None
    )


def _is_empty_outer_frame_at(
    text: str,
    pos: int,
    frame_start: int,
    bare_kind: str | bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether the value character at `pos` closes an enclosing frame or
    flattened field instead of opening credential content: an empty quoted
    string, a structural closer or `&` with nothing credential-shaped behind
    it, or a `&` that opens the next field. The nested known-scheme walk breaks
    on it so the inner scheme word masks as the ordinary single token, and the
    closer-led arm of `_strict_known_scheme_bare_value` has nothing before it to
    mask when it holds."""
    bare_kind = _coerce_bare_kind(bare_kind)
    query_field = _bare_query_field(bare_kind)
    if pos >= len(text):
        return False
    ch = text[pos]
    if ch in "\"'":
        return _is_strict_known_scheme_quote_empty(
            text, pos + 1, ("quoted", ch), frame_start, bare_kind, anchors, memo
        )
    if ch == "\\":
        if pos + 2 < len(text) and text[pos + 1] == "\\" and text[pos + 2] in "\"'":
            return _is_strict_known_scheme_quote_empty(
                text,
                pos + 3,
                ("double_escaped_quoted", text[pos + 2]),
                frame_start,
                bare_kind,
                anchors,
                memo,
            )
        if pos + 1 < len(text) and text[pos + 1] in "\"'":
            return _is_strict_known_scheme_quote_empty(
                text,
                pos + 2,
                ("escaped_quoted", text[pos + 1]),
                frame_start,
                bare_kind,
                anchors,
                memo,
            )
    if ch == "&":
        return query_field or (
            _strict_outer_frame_content_start(
                text, pos, query_field, anchors, memo, None
            )
            is None
        )
    if ch in ")]}>":
        return (
            _strict_outer_frame_content_start(
                text, pos, query_field, anchors, memo, None
            )
            is None
        )
    return False


#: The RFC 9110 `tchar` set. The unknown-scheme scan further excludes `'` and
#: `&`, which frame an enclosing Python/repr string or a flattened query field.
_AUTH_TCHAR: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    "!#$%&'*+-.^_`|~"
)


def _unknown_auth_scheme_credential_start(
    text: str,
    value_start: int,
    anchors: _PreservedAnchors,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> tuple[int, int] | None:
    """The scheme end and credential start of a bare value that opens with an
    unknown RFC 9110 scheme, or `None` when it does not.

    The scheme is one or more `tchar` characters except `'` and `&`, followed by
    SP or HTAB. Excluding `'` keeps an enclosing Python/repr quote intact and
    excluding `&` keeps a flattened query or empty-closer boundary. An
    already-redacted `***` or correlation token and a recognized header/key or
    PEM anchor never enter this mode, and a non-word scheme character glued to a
    recognized header or PEM anchor ends it so the anchor keeps its own lane."""
    n = len(text)
    if (
        _strict_preserved_prefix_end(
            text, value_start, anchors, query_field, memo
        )
        is not None
    ):
        return None
    if _is_anchor_at(text, value_start, anchors, query_field, memo):
        return None
    scheme_end = value_start
    while scheme_end < n:
        ch = text[scheme_end]
        if ch not in _AUTH_TCHAR or ch in "'&":
            break
        is_word = _is_ascii_alnum(ch) or ch == "_"
        if (
            not is_word
            and ch != "-"
            and _is_anchor_at(
                text, scheme_end + 1, anchors, query_field, memo
            )
        ):
            return None
        scheme_end += 1
    if scheme_end == value_start or scheme_end >= n or text[scheme_end] not in " \t":
        return None
    return scheme_end, _skip_hspace(text, scheme_end)


def _literal_whitespace_escape_end(text: str, pos: int) -> int | None:
    """End of a maximal odd backslash run ending in a literal whitespace
    escape letter, or `None`; even runs are literal content."""
    if pos >= len(text) or text[pos] != "\\" or (pos > 0 and text[pos - 1] == "\\"):
        return None
    run_end = pos
    while run_end < len(text) and text[run_end] == "\\":
        run_end += 1
    if (run_end - pos) % 2 == 1 and run_end < len(text) and text[run_end] in "tnr":
        return run_end + 1
    return None


def _skip_auth_whitespace(text: str, i: int) -> int:
    """Skip Python non-EOL whitespace plus literal whitespace escape atoms."""
    while True:
        nxt = _skip_python_non_eol_space(text, i)
        if nxt > i:
            i = nxt
            continue
        end = _literal_whitespace_escape_end(text, i)
        if end is None:
            return i
        i = end


def _skip_known_scheme_separator(text: str, i: int) -> int:
    """Skip the separator after a matched known scheme word, including literal
    whitespace escape atoms."""
    while True:
        nxt = _skip_hspace(text, i)
        if nxt > i:
            i = nxt
            continue
        end = _literal_whitespace_escape_end(text, i)
        if end is None:
            return i
        i = end


def _known_scheme_separator_has_line_break_escape(
    text: str, separator: tuple[int, int]
) -> bool:
    """Whether a matched known-scheme separator skipped a literal `\\n` or
    `\\r` escape atom, which still marks a record boundary for the
    nested-scheme walk."""
    i, end = separator
    while i < end:
        nxt = _skip_hspace(text, i)
        if nxt > i:
            i = nxt
            continue
        atom = _literal_whitespace_escape_end(text, i)
        if atom is None:
            return False
        if text[atom - 1] in "nr":
            return True
        i = atom
    return False


def _skip_known_scheme_credential_start(text: str, i: int) -> int:
    """Skip every raw or literal horizontal-whitespace atom before a credential."""
    while True:
        nxt = _skip_hspace(text, i)
        if nxt > i:
            i = nxt
            continue
        end = _literal_whitespace_escape_end(text, i)
        if end is None:
            return i
        i = end


def _known_scheme_separator(text: str, value_start: int) -> tuple[int, int] | None:
    """Return `(scheme_end, credential_start)` for a known-table scheme at
    `value_start` followed by horizontal whitespace or a literal whitespace
    escape, or `None`."""
    for scheme in _AUTH_HEADER_SCHEMES_LOWER:
        scheme_end = value_start + len(scheme)
        if not _starts_with_ascii_ci(text, value_start, scheme):
            continue
        has_separator = (
            scheme_end < len(text) and text[scheme_end] in " \t"
        ) or _literal_whitespace_escape_end(text, scheme_end) is not None
        if has_separator:
            return scheme_end, _skip_known_scheme_separator(text, scheme_end)
    return None


def _leading_known_scheme_end(text: str, value_start: int) -> int | None:
    """The end of a known-table auth scheme at `value_start` followed by
    horizontal whitespace or a literal whitespace escape, or `None`."""
    separator = _known_scheme_separator(text, value_start)
    return None if separator is None else separator[0]


def _auth_extended_value(
    text: str,
    value_start: int,
    frame_start: int,
    frame: tuple[str, str],
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    *,
    reclassified_wrapper: _QuoteFrame | None = None,
    enclosing_wrapper: _QuoteFrame | None = None,
) -> tuple[int, int] | None:
    """The credential span of one `Authorization`/`Proxy-Authorization` value,
    or `None`: a known-table scheme followed by `[ \\t]+` (then the rest of a
    quoted frame, or a bare `#auth-param` list / single token), or one
    scheme-less `token68` run at a clean boundary (the whole value inside a
    quoted frame)."""
    query_field = _bare_query_field(bare_kind)
    kind, quote = frame
    scheme_end = _leading_known_scheme_end(text, value_start)
    if scheme_end is not None:
        return _known_scheme_credential(
            text,
            scheme_end,
            value_start,
            frame_start,
            frame,
            bare_kind,
            memo,
            anchors=anchors,
            reclassified_wrapper=reclassified_wrapper,
            enclosing_wrapper=enclosing_wrapper,
        )
    token = _opaque_auth_token(text, value_start)
    if token is None:
        return None
    end = token[1]
    after = _skip_hspace(text, end)
    if kind == "bare":
        clamped_end = _anchor_prefix_end(
            text, token[0], token[1], anchors, query_field, memo
        )
        if clamped_end is None:
            return None
        if clamped_end < token[1]:
            clamped = text[token[0] : clamped_end]
            if len(clamped) < _OPAQUE_AUTH_MIN_BYTES or not _is_opaque_auth_credential(
                clamped
            ):
                return None
            token = (token[0], clamped_end)
            whole_value = True
        else:
            whole_value = (
                end >= len(text) or text[end].isspace() or text[end] in _AUTH_EXT_TOKEN_STOPS
            )
    else:
        whole_value = _auth_frame_closes_at(text, after, kind, quote)
    if not whole_value:
        return None
    return _checked_auth_span(text, token)


def _auth_bare_query_value_stop(text: str, start: int, end: int) -> tuple[str, int]:
    """The stop class and endpoint of a bare query-value separator scan."""
    i = start
    memo = _QuoteCloserMemo()
    while i < end:
        if text[i] == "&":
            return ("delimiter", i)
        frame = _auth_param_quote_frame(text, i)
        if frame is None:
            i += 1
            continue
        (kind, quote), open_len = frame
        outcome, pos = _scan_auth_quote_closer(
            text, i + open_len, kind, quote, True, memo
        )
        if outcome == "closed":
            i = min(pos + _auth_frame_closer_len(kind), end)
        elif (
            outcome == "malformed"
            and kind == "double_escaped_quoted"
            and _is_json_outer_quote_closer(text, pos, memo)
        ):
            return ("delimiter", min(pos, end))
        else:
            return ("fail_closed", end)
    return ("reached_limit", end)


def _auth_bare_query_value_end(text: str, start: int, end: int) -> int:
    """The end of a bare `=`-delimited auth value before its query separator."""
    stop, pos = _auth_bare_query_value_stop(text, start, end)
    return pos if stop == "delimiter" else end


def _auth_bare_query_value_end_with_policy(
    text: str,
    start: int,
    end: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    policy: str,
    memo: _AnchorScanMemo,
) -> int:
    """Keep a fail-closed span across a query separator its guard rejected."""
    cut = _auth_bare_query_value_end(text, start, end)
    if cut < end and text[cut] == "&":
        structural_prefix = any(
            c.isspace() or c in ",;:\"'\\])}>"
            for c in text[start:cut]
        )
        guard_rejected = structural_prefix or _tail_guard_rejects(
            text,
            _skip_python_non_eol_space(text, cut + 1),
            bare_kind,
            anchors,
            _separator_tail_guard_policy(policy),
            memo,
        )
        if guard_rejected:
            return end
        token_end = _correlation_token_end(text, start)
        if token_end is not None and token_end < end:
            return end
    return cut


def _strict_bare_query_policy(text: str, value_start: int) -> str:
    return (
        "inactive_reserved"
        if _leading_known_scheme_end(text, value_start) is not None
        else "scheme_correlation"
    )


def _strict_bare_query_value_end(
    text: str,
    start: int,
    end: int,
    bare_kind: str,
    value_start: int,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> int:
    return _auth_bare_query_value_end_with_policy(
        text,
        start,
        end,
        bare_kind,
        anchors,
        _strict_bare_query_policy(text, value_start),
        memo,
    )


def _record_strict_frame(
    frames: list[tuple[int, int]], text: str, start: int, end: int
) -> None:
    """Record one strict-owned header frame monotonically, asserting the sorted
    non-overlapping invariant the complement's monotonic cursor relies on."""
    assert 0 <= start <= end <= len(text)
    assert not frames or frames[-1][1] <= start
    frames.append((start, end))


def _auth_frame_closer_at(
    text: str, pos: int, frame: tuple[str, str]
) -> bool:
    kind, quote = frame
    if kind in ("quoted", "wrapper_quoted"):
        return text[pos : pos + 1] == quote
    if kind == "escaped_quoted":
        return text[pos : pos + 2] == "\\" + quote
    if kind == "double_escaped_quoted":
        return text[pos : pos + 3] == "\\\\" + quote
    return False


def _header_frame_owned_start(
    text: str,
    name_start: int,
    key_had_closing_quote: bool,
    frame_start: int,
) -> int:
    if key_had_closing_quote:
        return frame_start
    wrapper = _wrapper_quote_frame(text, name_start, False)
    if wrapper is not None:
        return name_start - (2 if wrapper[0] else 1)
    return name_start


def _strict_header_frame_starts_at(text: str, pos: int) -> bool:
    if not _header_left_boundary_ok(text, pos):
        return False
    for name in _AUTH_HEADER_NAMES + _API_KEY_HEADER_NAMES:
        end = pos + len(name)
        if end <= len(text) and _ascii_lower(text[pos:end]) == name:
            after_key = _skip_quote_frame(text, end)
            delimiter = _skip_hspace(text, after_key)
            if delimiter < len(text) and text[delimiter] in ":=":
                return True
    return False


def _header_frame_owned_end(text: str, end: int, frame: tuple[str, str]) -> int:
    if _auth_frame_closer_at(text, end, frame):
        extended = end + _auth_frame_closer_len(frame[0])
        if not _strict_header_frame_starts_at(text, extended):
            return extended
    return end


def _redacted_auth_frame_end(
    text: str,
    value_start: int,
    frame: tuple[str, str],
    anchors: _PreservedAnchors,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> int | None:
    if text.startswith("***", value_start):
        token_end = value_start + 3
    else:
        token_end = _correlation_token_end(text, value_start)
        if token_end is None:
            return None
    if frame[0] == "bare":
        end = _strict_preserved_prefix_end(
            text, value_start, anchors, query_field, memo
        )
        return end if end == token_end else None
    if _auth_frame_closer_at(text, token_end, frame):
        return _header_frame_owned_end(text, token_end, frame)
    return None


def _encoded_prose_token_end(
    text: str, end: int, limit: int, query_field: bool
) -> int:
    """Finish an extended-auth token after in-string stop punctuation."""
    while end < limit:
        if text[end] in " \t\r\n,;" or (query_field and text[end] == "&"):
            break
        if text[end] == "\\":
            run_start = end
            while end < limit and text[end] == "\\":
                end += 1
            if end < limit and text[end] in "nrt":
                end = run_start
                break
            if end < limit:
                end += 1
        else:
            end += 1
    return end


def _header_lane_spans(
    text: str,
    names: tuple[str, ...],
    value_at: Callable[
        [
            str,
            int,
            int,
            tuple[str, str],
            str,
            _QuoteFrame | None,
            _QuoteFrame | None,
            int,
            bool,
            _AnchorScanMemo,
        ],
        tuple[int, int] | None,
    ],
    *,
    strict_frames: list[tuple[int, int]] | None = None,
    strict_candidate_frames: list[tuple[int, int]] | None = None,
    strict_wrapper: bool = False,
    legacy_auth_companion: bool = False,
    anchors: _PreservedAnchors = _ANCHORS_NONE,
    array_lane: str | None = None,
) -> list[tuple[int, int]]:
    """One delimiter-driven header lane: `names` frames the headers, `value_at`
    resolves the credential span of one value frame, and a `=`-delimited bare
    value stops before the next flattened field's `&`. When `strict_frames` is
    supplied, every validated frame records the header-owned region the legacy
    `auth_headers` complement must skip. Delimiter-driven with a monotonic
    cursor, mirroring the live scanner's `:`/`=` walk in linear time."""
    driver = _SerializedArrayDriver(array_lane, anchors)
    reentry = array_lane in _ARRAY_REENTRY_LANES
    cursor = 0
    next_colon = text.find(":")
    next_equals = text.find("=")
    while next_colon != -1 or next_equals != -1:
        if next_equals == -1 or (next_colon != -1 and next_colon < next_equals):
            delimiter = next_colon
            next_colon = text.find(":", delimiter + 1)
        else:
            delimiter = next_equals
            next_equals = text.find("=", delimiter + 1)
        if delimiter < cursor:
            continue
        driver.flush_before(delimiter)
        lookup = driver.step_prose(delimiter)
        if lookup.jump is not None:
            cursor = lookup.jump
            continue
        active_prose = lookup.span
        if (
            text[delimiter] == ":"
            and array_lane is not None
            and _skip_hspace(text, delimiter + 1) < len(text)
            and text[_skip_hspace(text, delimiter + 1)] == "["
        ):
            bracket_pos = _skip_hspace(text, delimiter + 1)
            key = _serialized_array_key_before(names, text, delimiter, cursor)
            if key is not None and _header_left_boundary_ok(text, key[0]):
                array_name_start, key_frame = key
                owned_start = max(
                    cursor,
                    array_name_start - _auth_frame_closer_len(key_frame[0]),
                )
                outcome = driver.legacy_array(text, bracket_pos, key_frame)
                if strict_frames is not None:
                    _record_strict_frame(
                        strict_frames, text, owned_start, outcome.scan_end
                    )
                if outcome.emitted_any and strict_candidate_frames is not None:
                    _record_strict_frame(
                        strict_candidate_frames,
                        text,
                        owned_start,
                        outcome.scan_end,
                    )
                cursor = driver.next_cursor(outcome, bracket_pos, True)
                continue
            expected = (
                (active_prose.embedded_arity, active_prose.embedded_stride)
                if active_prose is not None and active_prose.embedded_arity >= 3
                else driver.encoded_deep_shape(text, delimiter)
            )
            deep_key = (
                _serialized_array_key_with_arity_before(
                    names, text, delimiter, cursor, expected[0], expected[1]
                )
                if expected is not None
                else None
            )
            if deep_key is not None and _header_left_boundary_ok(text, deep_key[0]):
                array_name_start, encoding = deep_key
                owned_start = max(cursor, array_name_start - (encoding.arity + 1))
                outcome = driver.deep_array(text, bracket_pos, encoding)
                if strict_frames is not None:
                    _record_strict_frame(
                        strict_frames, text, owned_start, outcome.scan_end
                    )
                if outcome.emitted_any and strict_candidate_frames is not None:
                    _record_strict_frame(
                        strict_candidate_frames,
                        text,
                        owned_start,
                        outcome.scan_end,
                    )
                cursor = driver.next_cursor(
                    outcome, bracket_pos, outcome.emitted_any
                )
                continue
        if lookup.skip_scalar:
            continue
        before = delimiter
        while before > cursor and text[before - 1] in " \t":
            before -= 1
        name_frame = _quote_frame_before(text, before, cursor)
        name_end = before if name_frame is None else before - name_frame[1]
        key_had_closing_quote = name_frame is not None
        name_start: int | None = None
        for name in names:
            if name_end >= len(name):
                cand = name_end - len(name)
                if cand >= cursor and _ascii_lower(text[cand:name_end]) == name:
                    name_start = cand
                    break
        if name_start is None or not _header_left_boundary_ok(text, name_start):
            continue
        parse_text, scan_memo = driver.scalar_input(text, active_prose)
        scan_memo.legacy_auth_companion = legacy_auth_companion
        bare_kind = _bare_frame_kind_at(
            text, name_start, delimiter, key_had_closing_quote
        )
        frame_start_frame = _quote_frame_before(text, name_start, cursor)
        frame_start = (
            name_start - frame_start_frame[1]
            if key_had_closing_quote and frame_start_frame is not None
            else name_start
        )
        (
            frame,
            value_start,
            raw_value_start,
            _key_q,
            empty_wrapper_closer,
            enclosing_wrapper,
        ) = _auth_value_frame_at(
            parse_text,
            name_start,
            delimiter,
            key_had_closing_quote,
            scan_memo,
        )
        query_field = text[delimiter] == "="
        reclassified_wrapper: _QuoteFrame | None = None
        if empty_wrapper_closer and strict_wrapper:
            frame, value_start, empty_wrapper_closer, reclassified_wrapper = (
                _reclassify_glued_empty_wrapper_frame(
                    parse_text,
                    value_start,
                    frame_start,
                    frame,
                    bare_kind,
                    anchors,
                    scan_memo,
                )
            )
        elif empty_wrapper_closer:
            outcome, resolved_frame, resolved_start, _wrapper = (
                _adjacent_wrapper_ownership(
                    parse_text,
                    value_start,
                    frame,
                    frame_start,
                    _bare_query_field(bare_kind),
                    anchors,
                    scan_memo,
                )
            )
            if outcome == "glued":
                frame, value_start = resolved_frame, resolved_start
                empty_wrapper_closer = False
        span = value_at(
            parse_text,
            value_start,
            frame_start,
            frame,
            bare_kind,
            reclassified_wrapper,
            enclosing_wrapper,
            raw_value_start,
            key_had_closing_quote,
            scan_memo,
        )
        if span is not None and frame[0] == "bare" and parse_text[delimiter] == "=":
            # A `=`-delimited bare credential is one field of a flattened
            # `key=value` dump, where `&` opens the next field, so it stops at
            # the separator; the `:` frame runs to the end of the line. Keep
            # the strict grammar's guard on a separator its fail-closed walk
            # deliberately crossed.
            if strict_wrapper:
                cut = _strict_bare_query_value_end(
                    parse_text,
                    span[0],
                    span[1],
                    bare_kind,
                    value_start,
                    anchors,
                    scan_memo,
                )
            else:
                cut = _auth_bare_query_value_end_with_policy(
                    parse_text,
                    span[0],
                    span[1],
                    bare_kind,
                    anchors,
                    "none",
                    scan_memo,
                )
            span = (span[0], cut)
            if span[1] <= span[0]:
                span = None
        if span is not None and reentry:
            string_end = (
                active_prose.content_end if active_prose is not None else None
            )
            encoded_end = driver.clamp_encoded_frame_end(text, span[0], name_start)
            if encoded_end is not None:
                string_end = (
                    min(string_end, encoded_end)
                    if string_end is not None
                    else encoded_end
                )
            if (
                array_lane == "auth_extended"
                and active_prose is not None
                and encoded_end is not None
                and string_end is not None
                and span[0] < span[1] < string_end
                and text[span[1]] in _AUTH_EXT_TOKEN_STOPS
            ):
                span = (
                    span[0],
                    _encoded_prose_token_end(
                        text, span[1], string_end, query_field
                    ),
                )
            if string_end is not None:
                clamped = (span[0], min(span[1], string_end))
                span = clamped if clamped[1] > clamped[0] else None
        owned_start = _header_frame_owned_start(
            text, name_start, key_had_closing_quote, frame_start
        )
        if span is None:
            if not empty_wrapper_closer and strict_frames is not None:
                frame_end = _redacted_auth_frame_end(
                    text,
                    value_start,
                    frame,
                    anchors,
                    _bare_query_field(bare_kind),
                    scan_memo,
                )
                if frame_end is None:
                    frame_end = _leading_known_scheme_end(text, value_start) or value_start
                _record_strict_frame(strict_frames, text, owned_start, frame_end)
            continue
        if _is_correlation_token(text[span[0] : span[1]]):
            if strict_frames is not None:
                _record_strict_frame(
                    strict_frames,
                    text,
                    owned_start,
                    _header_frame_owned_end(text, span[1], frame),
                )
            cursor = span[1]
            continue
        owned_end = _header_frame_owned_end(text, span[1], frame)
        if strict_frames is not None:
            _record_strict_frame(strict_frames, text, owned_start, owned_end)
        if strict_candidate_frames is not None:
            _record_strict_frame(
                strict_candidate_frames, text, owned_start, owned_end
            )
        driver.push_scalar(span)
        cursor = span[1]
    return driver.finish(text, None)


def _serialized_auth_array_at(
    text: str, pos: int
) -> tuple[int, tuple[str, str], int] | None:
    """The colon/frame/bracket offsets of a colon-delimited quoted
    `AUTH_HEADER_NAMES` array key whose name starts at `pos`."""
    n = len(text)
    if pos >= n or not _is_ascii_letter(text[pos]):
        return None
    for name in _AUTH_HEADER_NAMES:
        name_end = pos + len(name)
        if name_end > n or _ascii_lower(text[pos:name_end]) != name:
            continue
        if text[name_end : name_end + 1] in ('"', "'"):
            close_len = 1
        elif text[name_end : name_end + 1] == "\\":
            if text[name_end + 1 : name_end + 2] in ('"', "'"):
                close_len = 2
            elif (
                text[name_end + 1 : name_end + 2] == "\\"
                and text[name_end + 2 : name_end + 3] in ('"', "'")
            ):
                close_len = 3
            else:
                continue
        else:
            continue
        colon = _skip_hspace(text, name_end + close_len)
        if text[colon : colon + 1] != ":":
            continue
        bracket_pos = _skip_hspace(text, colon + 1)
        if text[bracket_pos : bracket_pos + 1] != "[":
            continue
        key = _serialized_array_key_before(
            _AUTH_HEADER_NAMES, text, colon, max(0, pos - close_len)
        )
        if key is not None and key[0] == pos:
            return colon, key[1], bracket_pos
    return None


def _auth_headers_rule_spans(
    text: str, anchors: _PreservedAnchors = _ANCHORS_NONE
) -> list[tuple[int, int]]:
    """The legacy `auth_headers` pass's edits: the framed/named arms plus a
    standalone `<scheme> <value>` credential, preserving active-owner anchors,
    with colon-delimited serialized header arrays handled per element."""

    driver = _SerializedArrayDriver(_ARRAY_LANE_AUTH_BASIC, anchors)
    pos = 0
    n = len(text)
    while pos < n:
        driver.flush_before(pos)
        lookup = driver.step_prose(pos)
        if lookup.jump is not None:
            pos = lookup.jump
            continue
        prose_bounds = lookup.span
        array_at = _serialized_auth_array_at(text, pos)
        if array_at is None:
            deep = _serialized_auth_array_at_any_arity(text, pos)
            if deep is not None:
                _colon, encoding, bracket_pos = deep
                active = (
                    (prose_bounds.embedded_arity, prose_bounds.embedded_stride)
                    if prose_bounds is not None and prose_bounds.embedded_arity >= 3
                    else driver.encoded_deep_shape(text, pos)
                )
                if active is not None and active[0] == encoding.arity:
                    encoding = encoding._replace(stride=active[1])
                    outcome = driver.deep_array(text, bracket_pos, encoding)
                    pos = driver.next_cursor(
                        outcome, bracket_pos, outcome.emitted_any
                    )
                    continue
        if array_at is not None:
            _colon, key_frame, bracket_pos = array_at
            outcome = driver.legacy_array(text, bracket_pos, key_frame)
            pos = driver.next_cursor(outcome, bracket_pos, True)
            continue
        if lookup.skip_scalar:
            pos += 1
            continue
        parse_text, scan_memo = driver.scalar_input(text, prose_bounds)
        span = _auth_headers_value(
            parse_text, pos, anchors, scan_memo
        ) or _bare_scheme_value(parse_text, pos, anchors, scan_memo)
        if span is not None:
            start, end = span
            if prose_bounds is not None:
                encoded_end = driver.clamp_encoded_frame_end(text, start, pos)
                string_end = (
                    min(encoded_end, prose_bounds.content_end)
                    if encoded_end is not None
                    else prose_bounds.content_end
                )
                end = min(end, string_end)
                # Do not detach a trailing escape introducer from its escaped
                # character, or the replacement would leave an unescaped quote.
                if end > start and end < string_end and text[end - 1] == "\\":
                    end += 1
                while (
                    start > prose_bounds.content_start
                    and text[start - 1] == "\\"
                ):
                    start -= 1
            if end > start:
                driver.push_scalar((start, end))
                pos = end
            else:
                pos += 1
        else:
            pos += 1
    return driver.finish(text, None)


def _auth_headers_extended_spans(
    text: str, anchors: _PreservedAnchors = _ANCHORS_NONE
) -> list[tuple[int, int]]:
    """The `auth_headers_extended` pass's edits: `Authorization`,
    `Proxy-Authorization`, and `proxy_authorization` credentials under the
    known HTTP authentication scheme table and the structural RFC 9110 §11.4 value grammar."""

    def value_at(
        candidate_text: str,
        value_start: int,
        frame_start: int,
        frame: tuple[str, str],
        bare_kind: str,
        reclassified_wrapper: _QuoteFrame | None,
        enclosing_wrapper: _QuoteFrame | None,
        _raw_value_start: int,
        _key_had_closing_quote: bool,
        memo: _AnchorScanMemo,
    ) -> tuple[int, int] | None:
        return _auth_extended_value(
            candidate_text,
            value_start,
            frame_start,
            frame,
            bare_kind,
            anchors,
            memo,
            reclassified_wrapper=reclassified_wrapper,
            enclosing_wrapper=enclosing_wrapper,
        )

    return _header_lane_spans(
        text,
        _AUTH_HEADER_NAMES,
        value_at,
        anchors=anchors,
        array_lane=_ARRAY_LANE_AUTH_EXTENDED,
    )


def _auth_headers_strict_spans(
    text: str,
    strict_frames: list[tuple[int, int]] | None = None,
    anchors: _PreservedAnchors = _ANCHORS_NONE,
    strict_candidate_frames: list[tuple[int, int]] | None = None,
) -> list[tuple[int, int]]:
    """The `auth_headers_strict` pass's edits: a known scheme keeps the
    extended grammar's own credential span, and every value no scheme vouches
    for fails closed to `***`. When `strict_frames` is supplied, every
    validated strict-owned header frame is recorded for the legacy complement."""
    legacy_companion = anchors.auth_legacy
    anchors = anchors._replace(auth_legacy=False)

    def value_at(
        candidate_text: str,
        value_start: int,
        frame_start: int,
        frame: tuple[str, str],
        bare_kind: str,
        reclassified_wrapper: _QuoteFrame | None,
        enclosing_wrapper: _QuoteFrame | None,
        raw_value_start: int,
        key_had_closing_quote: bool,
        memo: _AnchorScanMemo,
    ) -> tuple[int, int] | None:
        return _strict_auth_value(
            candidate_text,
            value_start,
            frame_start,
            frame,
            bare_kind,
            anchors,
            memo,
            reclassified_wrapper=reclassified_wrapper,
            enclosing_wrapper=enclosing_wrapper,
            raw_value_start=raw_value_start,
            key_had_closing_quote=key_had_closing_quote,
        )

    return _header_lane_spans(
        text,
        _AUTH_HEADER_NAMES,
        value_at,
        strict_frames=strict_frames,
        strict_candidate_frames=strict_candidate_frames,
        strict_wrapper=True,
        legacy_auth_companion=legacy_companion,
        anchors=anchors,
        array_lane=_ARRAY_LANE_AUTH_STRICT,
    )


def _auth_headers_strict_complement_spans(
    text: str,
    strict_frames: list[tuple[int, int]],
    anchors: _PreservedAnchors = _ANCHORS_NONE,
) -> list[tuple[int, int]]:
    """Scan outside strict-owned header frames for the legacy `auth_headers`
    grammar: standalone `Bearer`/`Token`/`Basic`, hyphen-prefixed
    `*Authorization:` (`X-Authorization:`), and Unicode-folded header names.
    One linear pass over `text` with both `pos` and `frame_idx` strictly
    monotonic."""
    spans: list[tuple[int, int]] = []
    memo = _AnchorScanMemo()
    frame_idx = 0
    pos = 0
    n = len(text)
    fail_closed_until = 0
    while pos < n:
        while frame_idx < len(strict_frames) and strict_frames[frame_idx][1] <= pos:
            frame_idx += 1
        if pos < fail_closed_until:
            chunk_start = pos
            while chunk_start < fail_closed_until and text[chunk_start].isspace():
                if text[chunk_start] in "\r\n":
                    break
                chunk_start += 1
            if chunk_start >= fail_closed_until:
                pos = fail_closed_until
                fail_closed_until = 0
                continue
            at = chunk_start
            restarted = False
            while at < fail_closed_until:
                while (
                    frame_idx < len(strict_frames)
                    and strict_frames[frame_idx][1] <= at
                ):
                    frame_idx += 1
                if frame_idx < len(strict_frames):
                    fs, fe = strict_frames[frame_idx]
                    if at >= fs:
                        checked = _checked_uncovered_auth_span(
                            text, chunk_start, at
                        )
                        if checked is not None:
                            spans.append(checked)
                        at = fe
                        chunk_start = fe
                        continue
                    if fs < fail_closed_until:
                        limit = (
                            fs - 1
                            if fs > chunk_start and text[fs - 1] in "?&"
                            else fs
                        )
                        if limit > chunk_start:
                            checked = _checked_uncovered_auth_span(
                                text, chunk_start, limit
                            )
                            if checked is not None:
                                spans.append(checked)
                        pos = fs
                        restarted = True
                        break
                if _auth_headers_value(text, at, anchors, memo) is not None or (
                    _bare_scheme_value(text, at, anchors, memo) is not None
                ):
                    if at > chunk_start:
                        checked = _checked_uncovered_auth_span(
                            text, chunk_start, at
                        )
                        if checked is not None:
                            spans.append(checked)
                    fail_closed_until = 0
                    pos = at
                    restarted = True
                    break
                at += 1
            if restarted:
                continue
            if fail_closed_until > chunk_start:
                checked = _checked_uncovered_auth_span(
                    text, chunk_start, fail_closed_until
                )
                if checked is not None:
                    spans.append(checked)
            pos = fail_closed_until
            fail_closed_until = 0
            continue
        if frame_idx < len(strict_frames) and pos >= strict_frames[frame_idx][0]:
            pos = strict_frames[frame_idx][1]
            continue
        span = _auth_headers_value(text, pos, anchors, memo) or _bare_scheme_value(
            text, pos, anchors, memo
        )
        if span is not None:
            start, end = span
            if frame_idx < len(strict_frames) and end > strict_frames[frame_idx][0]:
                frame_start, frame_end = strict_frames[frame_idx]
                if start >= frame_start:
                    pos += 1
                    continue
                original_end = end
                prefix_end = frame_start
                if prefix_end > start and text[prefix_end - 1] in "?&":
                    prefix_end -= 1
                checked = _checked_auth_span(text, (start, prefix_end))
                if checked is not None:
                    spans.append(checked)
                if original_end > frame_end:
                    fail_closed_until = max(fail_closed_until, original_end)
                pos = frame_end
                continue
            checked = _checked_auth_span(text, (start, end))
            if checked is not None:
                spans.append(checked)
                pos = max(checked[1], pos + 1)
            else:
                pos += 1
        else:
            pos += 1
    return _except_correlation_tokens(text, spans)


def _known_scheme_correlation_token_end_at(text: str, start: int) -> int | None:
    """The end offset of a scheme-collapsed correlation token whose head is a
    known-table auth scheme."""
    found = _correlation_token_at(text, start)
    if found is None:
        return None
    head, end = found
    return end if _ascii_lower(head) in _AUTH_HEADER_SCHEMES_LOWER else None


def _scheme_correlation_credential(
    text: str,
    value_start: int,
    frame: tuple[str, str],
    bare_kind: str,
    key_had_closing_quote: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> tuple[int, int] | None:
    """The credential span of a bare scheme-collapsed `scrub_secrets`
    correlation token closing at a clean value boundary with no guarded tail.
    Quoted and quoted-key frames decline so the ordinary strict grammar
    resolves them."""
    if frame[0] != "bare" or key_had_closing_quote:
        return None
    token_end = _known_scheme_correlation_token_end_at(text, value_start)
    if token_end is None:
        return None
    query_field = _bare_query_field(bare_kind)
    if token_end >= len(text):
        stopped_at_end = True
    else:
        char = text[token_end]
        stopped_at_end = (
            char.isspace()
            or char in _AUTH_EXT_TOKEN_STOPS
            or char == "&"
            or _is_anchor_separator_at(
                text, token_end, anchors, query_field, memo
            )
        )
    if not stopped_at_end:
        return None
    if not _is_auth_value_tail_boundary(
        text, token_end, bare_kind, anchors, memo, "scheme_correlation"
    ) or _prose_tail_has_guarded_separator(
        text, token_end, bare_kind, anchors, "credential_aware", memo
    ):
        return None
    return _checked_auth_span(text, (value_start, token_end))


def _strict_auth_value(
    text: str,
    value_start: int,
    frame_start: int,
    frame: tuple[str, str],
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    *,
    raw_value_start: int,
    key_had_closing_quote: bool,
    reclassified_wrapper: _QuoteFrame | None = None,
    enclosing_wrapper: _QuoteFrame | None = None,
) -> tuple[int, int] | None:
    """The credential span of a strict auth-header value: a known scheme
    delegates to `_known_scheme_credential(..., strict_bare=True)`, a bare
    unknown scheme resolves its credential against the `#auth-param` grammar so
    a secret parameter or list element masks while a later field survives, and
    everything else delegates to `_strict_opaque_value`."""
    delimiter_query_field = _bare_query_field(bare_kind)
    scheme_start = value_start
    if frame[0] == "bare" and reclassified_wrapper is not None:
        wrapper_at = _quote_frame_at(text, value_start)
        if wrapper_at is not None and wrapper_at[0] == reclassified_wrapper:
            scheme_start = value_start + wrapper_at[1]
    scheme_end = _leading_known_scheme_end(text, scheme_start)
    if scheme_end is not None:
        return _known_scheme_credential(
            text,
            scheme_end,
            scheme_start,
            frame_start,
            frame,
            bare_kind,
            memo,
            strict_bare=True,
            anchors=anchors,
            reclassified_wrapper=reclassified_wrapper,
            enclosing_wrapper=enclosing_wrapper,
        )
    span = _scheme_correlation_credential(
        text,
        value_start,
        frame,
        bare_kind,
        key_had_closing_quote,
        anchors,
        memo,
    )
    if span is not None:
        return span
    # URI-query auth headers carry `<scheme> <credential>` values that must
    # fail closed across whitespace once no recognized scheme or correlation
    # token claims them, so opaque and punctuation-led values use the
    # flattened-`=` boundaries instead of stopping at the first space.
    if (
        bare_kind == _BARE_KIND_URI_QUERY
        and _strict_preserved_prefix_end(
            text, value_start, anchors, delimiter_query_field, memo
        )
        is None
    ):
        bare_kind = _BARE_KIND_FLATTENED_EQ
    kind, quote = frame
    if (
        kind in ("wrapper_quoted", "escaped_quoted", "double_escaped_quoted")
        and not _is_reserved_anchor_shape_at(text, value_start)
        and (unknown := _unknown_auth_scheme_credential_start(
            text, value_start, anchors, delimiter_query_field, memo
        ))
        is not None
    ):
        _, credential_start = unknown
        if _immediate_empty_quote_pair_at(text, credential_start) is not None:
            frame_wrapper = (
                (False, quote)
                if kind == "wrapper_quoted"
                else (True, quote)
                if kind == "escaped_quoted"
                else None
            )
            end = _strict_bare_content_end_with_mode(
                text,
                credential_start,
                delimiter_query_field,
                _STRICT_COMMA_UNKNOWN_SCHEME_OWS_LIST,
                anchors,
                memo,
                frame_start,
                _ROLE_INITIAL,
                reclassified_wrapper=reclassified_wrapper,
                enclosing_wrapper=enclosing_wrapper or frame_wrapper,
                policy="scheme_correlation",
            )
            return _checked_auth_span(text, (value_start, end))
    if kind == "bare":
        stop_at_amp = delimiter_query_field
        unknown = (
            _unknown_auth_scheme_credential_start(
                text, scheme_start, anchors, stop_at_amp, memo
            )
            if not _is_reserved_anchor_shape_at(text, value_start)
            else None
        )
        if unknown is not None:
            scheme_end, credential_start = unknown
            if credential_start >= len(text) or text[credential_start] in "\r\n":
                return _checked_auth_span(text, (value_start, credential_start))
            candidate = _classify_anchor_at(text, credential_start)
            if candidate is not None:
                if _is_delegable_anchor_at(
                    text, candidate, anchors, stop_at_amp, memo
                ):
                    return _checked_auth_span(text, (value_start, scheme_end))
                end = _strict_known_scheme_bare_fail_closed_end(
                    text, credential_start, stop_at_amp, anchors, memo
                )
                return _checked_auth_span(text, (value_start, end))
            if _is_legacy_auth_header_anchor_at(text, credential_start):
                end = _strict_known_scheme_bare_fail_closed_end(
                    text, credential_start, stop_at_amp, anchors, memo
                )
                return _checked_auth_span(text, (value_start, end))
            anchor = _is_anchor_at(
                text, credential_start, anchors, stop_at_amp, memo
            )
            # A `=` glued to the name and followed by a spaced value is the
            # shape a padded `token68` takes before log prose, so it fails
            # closed rather than being read as a field or `#auth-param`.
            padding = _is_glued_eq_padding_before_hspace(text, credential_start)
            if not (padding and not anchor):
                param_kind, param_pos = _classify_auth_param_start(
                    text, credential_start
                )
                if param_kind == "malformed":
                    return _checked_auth_span(
                        text,
                        (
                            value_start,
                            _auth_bare_fail_closed_end(text, param_pos, stop_at_amp),
                        ),
                    )
                if param_kind == "valid":
                    end, saw_comma_or_quote = _auth_param_list_end_detailed(
                        text,
                        credential_start,
                        stop_at_amp,
                        memo.quote_closer,
                    )
                    # A parameter list, or any non-anchor parameter, is the
                    # unknown scheme's own credential. A lone anchored
                    # parameter is the next lane's field, so the opaque walk
                    # stops before it.
                    if saw_comma_or_quote or not anchor:
                        # Resume the strict walk so a non-field suffix masks in
                        # this same round while a real field still survives.
                        end = _strict_value_end_scan(
                            text,
                            end,
                            _STRICT_COMMA_UNKNOWN_SCHEME_OWS_LIST,
                            stop_at_amp,
                            anchors,
                            memo,
                            None,
                            reclassified_wrapper or enclosing_wrapper,
                            field_start=frame_start,
                            policy="scheme_correlation",
                        )
                        return _checked_auth_span(text, (value_start, end))
                    return _strict_opaque_value(
                        text,
                        value_start,
                        frame_start,
                        frame,
                        bare_kind,
                        anchors,
                        memo,
                        reclassified_wrapper=reclassified_wrapper,
                        enclosing_wrapper=enclosing_wrapper,
                        raw_value_start=raw_value_start,
                        key_had_closing_quote=key_had_closing_quote,
                    )
            if anchor:
                return _checked_auth_span(text, (value_start, scheme_end))
            # Only a clean semicolon tail after the scheme word keeps the
            # established span geometry. Malformed tails stay fail-closed.
            role = _ROLE_INITIAL
            if text[credential_start : credential_start + 1] == ";":
                context = _StrictFrameContext(
                    frame_start=frame_start,
                    role=_ROLE_INITIAL,
                    comma_blocks_eq=True,
                )
                if (
                    _strict_frame_tail_scan_start(
                        text,
                        credential_start,
                        stop_at_amp,
                        anchors,
                        memo,
                        context,
                    )[0]
                    == "clean_start"
                ):
                    role = _ROLE_AFTER_RESOLVED_PREFIX
            end = _strict_bare_content_end_with_mode(
                text,
                credential_start,
                stop_at_amp,
                _STRICT_COMMA_UNKNOWN_SCHEME_OWS_LIST,
                anchors,
                memo,
                frame_start,
                role,
                reclassified_wrapper=reclassified_wrapper,
                enclosing_wrapper=enclosing_wrapper,
                policy="scheme_correlation",
            )
            return _checked_auth_span(text, (value_start, end))
    return _strict_opaque_value(
        text,
        value_start,
        frame_start,
        frame,
        bare_kind,
        anchors,
        memo,
        reclassified_wrapper=reclassified_wrapper,
        enclosing_wrapper=enclosing_wrapper,
        raw_value_start=raw_value_start,
        key_had_closing_quote=key_had_closing_quote,
    )


def _value_derived_frame_open_len(
    text: str, value_start: int, kind: str, quote: str
) -> int | None:
    open_len = {
        "quoted": 1,
        "escaped_quoted": 2,
        "double_escaped_quoted": 3,
    }.get(kind)
    if open_len is None or value_start < open_len or value_start > len(text):
        return None
    expected = {
        "quoted": quote,
        "escaped_quoted": "\\" + quote,
        "double_escaped_quoted": "\\\\" + quote,
    }[kind]
    return open_len if text[value_start - open_len : value_start] == expected else None


_DEFAULT_IGNORABLE_RANGES = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)
_NON_DI_RENDERLESS = frozenset(
    {
        0x2800,
        0x16FE4,
        0x13441,
        0x13442,
        0x2D7F,
        0x1107F,
        0x113D0,
        0x11A47,
        0x11A99,
        0x11F42,
        0x1BC9D,
    }
)


def _has_visible_ink(text: str) -> bool:
    """The independent oracle's `fold_impl::has_visible_ink` counterpart."""
    return any(
        ch.isprintable()
        and not ch.isspace()
        and ord(ch) not in _NON_DI_RENDERLESS
        and not any(start <= ord(ch) <= end for start, end in _DEFAULT_IGNORABLE_RANGES)
        for ch in text
    )


def _is_clean_immediate_empty_amp_tail(
    text: str,
    closer_end: int,
    frame_start: int,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    *,
    enclosing_wrapper: _QuoteFrame | None = None,
) -> bool:
    """Whether an immediate empty pair's `&` tail ends cleanly, including at
    the enclosing wrapper's own closer."""
    context = _StrictFrameContext(
        frame_start=frame_start,
        role=_ROLE_INITIAL,
        comma_blocks_eq=False,
    )
    tail_kind, tail_at = _frame_run_scan(
        text, closer_end, True, query_field, anchors, memo, context
    )
    return tail_kind == "clean" or (
        tail_kind == "content"
        and enclosing_wrapper is not None
        and _is_clean_enclosing_wrapper_closer(
            text,
            tail_at,
            enclosing_wrapper,
            query_field,
            anchors,
            memo,
        )
    )


def _strict_value_derived_glued_tail_span(
    text: str,
    frame_content_start: int,
    kind: str,
    quote: str,
    outcome: str,
    pos: int,
    frame_start: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    *,
    enclosing_wrapper: _QuoteFrame | None = None,
) -> tuple[int, int] | None:
    """Fail closed over a value-derived quoted frame's unbound glued tail."""
    query_field = _bare_query_field(bare_kind)
    comma_mode = (
        _STRICT_COMMA_URI_QUERY
        if bare_kind == _BARE_KIND_URI_QUERY
        else _STRICT_COMMA_OWS_LIST
    )
    if outcome != "closed":
        return None
    open_len = _value_derived_frame_open_len(
        text, frame_content_start, kind, quote
    )
    if open_len is None:
        return None
    closer_end = pos + _auth_frame_closer_len(kind)
    if (
        pos == frame_content_start
        and not query_field
        and text[closer_end : closer_end + 1] == "&"
    ):
        clean_tail = _is_clean_immediate_empty_amp_tail(
            text,
            closer_end,
            frame_start,
            query_field,
            anchors,
            memo,
            enclosing_wrapper=enclosing_wrapper,
        )
    else:
        clean_tail = (
            (
                _is_strict_outer_quote_closer_with_kind(
                    text, closer_end, bare_kind, memo, anchors
                )
                and not _strict_quoted_tail_has_guarded_content(
                    text,
                    closer_end,
                    bare_kind,
                    anchors,
                    (
                        "legacy_residual"
                        if text[frame_content_start:pos] == "***"
                        else "credential_aware"
                    ),
                    memo,
                )
            )
            or _is_frame_json_outer_quote_closer(
                text, closer_end, kind, quote, memo.quote_closer
            )
            or (
                kind in ("escaped_quoted", "double_escaped_quoted")
                and (
                    _is_escaped_wrapper_close_before_json_delimiter(
                        text, closer_end, quote, bare_kind, anchors, memo
                    )
                    or (
                        text[closer_end : closer_end + 1] == "\\"
                        and text[closer_end + 1 : closer_end + 2] == quote
                        and _is_strict_outer_quote_closer_with_kind(
                            text, closer_end + 2, bare_kind, memo, anchors
                        )
                    )
                )
            )
            or (
                enclosing_wrapper is not None
                and (
                    _matches_clean_wrapper_closer_at(
                        text,
                        closer_end,
                        enclosing_wrapper,
                        query_field,
                        anchors,
                        memo,
                    )
                    or _is_clean_enclosing_wrapper_closer(
                        text,
                        closer_end,
                        enclosing_wrapper,
                        query_field,
                        anchors,
                        memo,
                    )
                )
            )
        )
    if clean_tail:
        return None
    frame_start_offset = frame_content_start - open_len
    tail_end = _strict_bare_content_end_with_mode(
        text,
        closer_end,
        query_field,
        comma_mode,
        anchors,
        memo,
        frame_start,
        _ROLE_AFTER_RESOLVED_PREFIX,
        enclosing_wrapper=enclosing_wrapper,
        policy="scheme_correlation",
    )
    separator = _known_scheme_separator(text, closer_end)
    if separator is not None:
        cred_start = separator[1]
        known_end = _strict_known_scheme_bare_fail_closed_end(
            text,
            cred_start,
            query_field,
            anchors,
            memo,
            frame_start=frame_start,
            wrapper=enclosing_wrapper,
            bare_kind=bare_kind,
        )
        tail_end = max(tail_end, known_end)
    resume_after_amp = (
        pos == frame_content_start
        and not query_field
        and closer_end < tail_end < len(text)
        and text[tail_end] == "&"
    )
    if tail_end < len(text) and (tail_end == closer_end or resume_after_amp):
        tail_end = _strict_value_end_scan(
            text,
            tail_end + 1,
            comma_mode,
            query_field,
            anchors,
            memo,
            None,
            enclosing_wrapper,
            field_start=frame_start,
            policy="scheme_correlation",
        )
    if enclosing_wrapper is not None:
        clamped = _clamp_wrapper_quote_end(
            text,
            closer_end,
            tail_end,
            enclosing_wrapper,
            frame_start,
            bare_kind,
            anchors,
            memo,
        )
        if clamped is not None:
            tail_end = clamped
    tail = text[closer_end:tail_end]
    if not _has_visible_ink(tail):
        return None
    return _checked_auth_span(text, (frame_start_offset, tail_end))


def _strict_opaque_value(
    text: str,
    value_start: int,
    frame_start: int,
    frame: tuple[str, str],
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    *,
    raw_value_start: int,
    key_had_closing_quote: bool,
    reclassified_wrapper: _QuoteFrame | None = None,
    enclosing_wrapper: _QuoteFrame | None = None,
) -> tuple[int, int] | None:
    """The strict value span of a header value no scheme vouches for.

    A quoted frame masks whole up to its closer and fails closed to the
    line/record end when the closer never arrives. A bare value walks the
    RFC 9110 comma-OWS list and masks from its first byte to the earliest
    record boundary, recognized anchor, or comma-OWS-introduced nonempty
    `name=value` field (left outside for the logfmt lane). Both arms skip an
    empty or whitespace-only value, and both leave an already-masked `***` and
    a `scrub_secrets` correlation token verbatim."""
    delimiter_query_field = _bare_query_field(bare_kind)
    kind, quote = frame
    if kind == "bare":
        if reclassified_wrapper is not None:
            span = _reclassified_empty_wrapper_anchor_span(
                text,
                value_start,
                reclassified_wrapper,
                frame_start,
                bare_kind,
                anchors,
                memo,
            )
            if span is not None:
                return span
        return _strict_comma_ows_list_value(
            text,
            value_start,
            frame_start,
            bare_kind,
            anchors,
            memo,
            reclassified_wrapper=reclassified_wrapper,
            enclosing_wrapper=enclosing_wrapper,
        )
    if _is_pem_private_key_header_at(text, value_start):
        return None
    if kind == "wrapper_quoted" and _is_anchor_at(
        text, value_start, anchors, delimiter_query_field, memo
    ):
        return None
    outcome, pos = _scan_auth_quote_closer(
        text, value_start, kind, quote, delimiter_query_field, memo.quote_closer
    )
    wrapper = reclassified_wrapper or enclosing_wrapper
    if (
        not key_had_closing_quote
        and bare_kind != _BARE_KIND_URI_QUERY
        and outcome == "closed"
        and _value_derived_frame_open_len(text, value_start, kind, quote)
        is not None
    ):
        closer_end = pos + _auth_frame_closer_len(kind)
        ws_after = _skip_hspace(text, closer_end)
        if text[ws_after : ws_after + 1] == ",":
            nxt = _comma_ows_list_continuation(
                text,
                ws_after,
                _STRICT_COMMA_OWS_LIST,
                anchors,
                delimiter_query_field,
                False,
                memo,
                None,
                wrapper,
            )
            if nxt is not None:
                if _is_preserved_quoted_element(text, value_start, pos):
                    tail_start = _strict_preserved_list_tail_start(
                        text,
                        nxt,
                        bare_kind,
                        wrapper,
                        frame_start,
                        anchors,
                        memo,
                    )
                    if tail_start is None:
                        return None
                    list_end = _strict_value_end_scan(
                        text,
                        tail_start,
                        _STRICT_COMMA_OWS_LIST,
                        delimiter_query_field,
                        anchors,
                        memo,
                        None,
                        wrapper,
                        field_start=frame_start,
                    )
                    return _checked_comma_ows_list_span(text, (tail_start, list_end))
                list_end = _strict_value_end_scan(
                    text,
                    nxt,
                    _STRICT_COMMA_OWS_LIST,
                    delimiter_query_field,
                    anchors,
                    memo,
                    None,
                    wrapper,
                    field_start=frame_start,
                )
                return _checked_comma_ows_list_span(text, (raw_value_start, list_end))
    glued = _strict_value_derived_glued_tail_span(
        text,
        value_start,
        kind,
        quote,
        outcome,
        pos,
        frame_start,
        bare_kind,
        anchors,
        memo,
        enclosing_wrapper=enclosing_wrapper,
    )
    if glued is not None:
        return glued
    if outcome == "malformed":
        end = pos
        while end < len(text) and text[end] not in "\r\n":
            end += 1
    else:
        end = pos
    end = _clamp_enclosing_wrapper_end(
        text,
        value_start,
        frame_start,
        frame,
        end,
        bare_kind,
        anchors,
        memo,
        reclassified_wrapper or enclosing_wrapper,
    )
    if not text[value_start:end].strip():
        return None
    return _checked_auth_span(text, (value_start, end))


#: How a bare value classifies a `,` it reaches, mirroring the Rust core's
#: `StrictCommaMode`. `record_tail` is the strict lanes' original rule (a comma
#: ends the value only when followed by a record tail or recognized anchor;
#: otherwise it is value content); `comma_ows_list` is the scheme-less
#: fail-closed value's rule (a comma followed by RFC 9110 OWS continues the
#: credential into the next list element, except before a nonempty `name=value`
#: field, a closer/quote terminator, or a recognized anchor);
#: `unknown_scheme_ows_list` also treats a following `#auth-param` element as
#: the unknown scheme's own credential.
_STRICT_COMMA_RECORD_TAIL = "record_tail"
_STRICT_COMMA_OWS_LIST = "comma_ows_list"
_STRICT_COMMA_LEGACY_OWS_LIST = "legacy_comma_ows_list"
_STRICT_COMMA_UNKNOWN_SCHEME_OWS_LIST = "unknown_scheme_ows_list"
_STRICT_COMMA_URI_QUERY = "uri_query"

_BARE_KIND_COLON = "colon"
_BARE_KIND_FLATTENED_EQ = "flattened_eq"
_BARE_KIND_URI_QUERY = "uri_query"


def _bare_query_field(bare_kind: str) -> bool:
    return bare_kind != _BARE_KIND_COLON


def _bare_kind_from_query_field(query_field: bool) -> str:
    return _BARE_KIND_FLATTENED_EQ if query_field else _BARE_KIND_COLON


def _coerce_bare_kind(value: str | bool) -> str:
    return _bare_kind_from_query_field(value) if isinstance(value, bool) else value


def _bare_frame_kind_at(
    text: str, name_start: int, delimiter: int, key_had_closing_quote: bool
) -> str:
    if text[delimiter] != "=":
        return _BARE_KIND_COLON
    if (
        not key_had_closing_quote
        and name_start > 0
        and text[name_start - 1] in "?&"
    ):
        return _BARE_KIND_URI_QUERY
    return _BARE_KIND_FLATTENED_EQ


def _is_quoted_element_start(text: str, i: int, start: int) -> bool:
    """Whether a quote or escaped-quote opener at `i` begins a list element."""
    if i == start:
        return True
    if text[i - 1] in " \t,=":
        return True
    return i >= start + 2 and text[i - 2] == "\\" and text[i - 1] in "tnr"


def _serialized_list_quote_frame(text: str, at: int) -> tuple[str, int] | None:
    quote_pos = at
    while quote_pos < len(text) and text[quote_pos] == "\\":
        quote_pos += 1
    arity = quote_pos - at
    if arity < 3 or quote_pos >= len(text) or text[quote_pos] not in "\"'":
        return None
    return text[quote_pos], arity


def _scan_quoted_element_closer(
    text: str,
    start: int,
    frame: tuple[str, str],
    wrapper: _QuoteFrame | None,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> tuple[str, int]:
    """Scan one atomic quoted list element to its canonical closer, stopping
    without rewinding on a line break, outer wrapper closer, or JSON outer
    quote closer."""
    n = len(text)
    kind, quote = frame
    if kind == "bare":
        return ("stopped", n)
    i = start
    deferred_safe: int | None = None
    while i < n:
        ch = text[i]
        if wrapper is not None:
            outer_quote = wrapper[1]
            if (ch == "\\" or ch == outer_quote) and _matches_wrapper_closer_at(
                text, i, wrapper, query_field, memo.quote_closer
            ):
                return ("stopped", i)
        if ch in "\r\n":
            return ("stopped", i)
        if (
            wrapper is None
            and ch in ("\"", "'", "\\")
            and _is_frame_json_outer_quote_closer(
                text, i, kind, quote, memo.quote_closer
            )
        ):
            return ("stopped", i)
        if kind in ("quoted", "wrapper_quoted"):
            if ch == quote:
                return ("closed", i + 1)
            if ch == "\\":
                run_start = i
                run_end = i
                while run_end < n and text[run_end] == "\\":
                    run_end += 1
                slashes = run_end - run_start
                if run_end < n and text[run_end] == quote:
                    quote_pos = run_end
                    if slashes % 2 == 1:
                        i = quote_pos + 1
                        continue
                    decision = _classify_even_quote_suffix(
                        text,
                        quote_pos,
                        quote,
                        query_field,
                        memo.quote_closer,
                    )
                    if decision == "close":
                        return ("closed", quote_pos + 1)
                    if decision == "defer_safe":
                        deferred_safe = quote_pos
                    i = quote_pos + 1
                    continue
                i = run_end
                continue
            i += 1
            continue
        if kind == "escaped_quoted":
            if ch == quote:
                if wrapper is None:
                    i += 1
                    continue
                return ("stopped", i)
            if ch != "\\":
                i += 1
                continue
            run_start = i
            run_end = i
            while run_end < n and text[run_end] == "\\":
                run_end += 1
            slashes = run_end - run_start
            if run_end >= n or text[run_end] != quote:
                i = run_end
                continue
            quote_pos = run_end
            rem = slashes % 4
            if rem == 1:
                if slashes == 1 or _classify_escaped_even_quote_suffix(
                    text, quote_pos, quote, query_field, memo.quote_closer
                ) != "content":
                    return ("closed", quote_pos + 1)
                i = quote_pos + 1
            elif rem == 3:
                i = quote_pos + 1
            else:
                if (
                    _classify_even_quote_suffix(
                        text, quote_pos, quote, query_field, memo.quote_closer
                    )
                    == "close"
                ):
                    return ("stopped", quote_pos)
                i = quote_pos + 1
            continue
        # double_escaped_quoted
        if ch == quote:
            if wrapper is None:
                i += 1
                continue
            return ("stopped", i)
        if ch != "\\":
            i += 1
            continue
        run_start = i
        run_end = i
        while run_end < n and text[run_end] == "\\":
            run_end += 1
        slashes = run_end - run_start
        if run_end >= n or text[run_end] != quote:
            i = run_end
            continue
        quote_pos = run_end
        rem = slashes % 8
        if rem == 2:
            return ("closed", quote_pos + 1)
        if rem == 6:
            i = quote_pos + 1
            continue
        if slashes % 2 == 0 and _classify_even_quote_suffix(
            text, quote_pos, quote, query_field, memo.quote_closer
        ) == "close":
            return ("stopped", quote_pos)
        i = quote_pos + 1
    if deferred_safe is not None:
        return ("closed", deferred_safe + 1)
    return ("stopped", n)


def _is_preserved_quoted_element(
    text: str, content_start: int, close_pos: int
) -> bool:
    """Whether quoted element content is already redacted (`***` or one
    correlation token)."""
    if content_start >= close_pos:
        return False
    content = text[content_start:close_pos]
    return content == "***" or _is_correlation_token(content)


def _is_clean_preserved_list_tail(
    text: str,
    after: int,
    bare_kind: str,
    wrapper: _QuoteFrame | None,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether a preserved list element's tail at `after` ends cleanly."""
    query_field = _bare_query_field(bare_kind)
    clean_boundary = (
        after >= len(text)
        or text[after] in "\r\n"
        or (
            wrapper is not None
            and _matches_wrapper_closer_at(
                text, after, wrapper, query_field, memo.quote_closer
            )
        )
        or _is_strict_outer_quote_closer_with_kind(
            text, after, bare_kind, memo, anchors
        )
        or _is_anchor_at(text, after, anchors, query_field, memo)
        or _is_strict_field_or_delegable_anchor_at(
            text, after, anchors, query_field, memo
        )
    )
    if not clean_boundary:
        return False
    tail_position = None
    if after < len(text):
        ch = text[after]
        if ch.isspace():
            tail_position = _skip_python_non_eol_space(text, after)
        elif ch in (",", ";", "&"):
            tail_position = _skip_python_non_eol_space(text, after + 1)
    return not (
        tail_position is not None
        and _preserved_tail_verdict(
            text, tail_position, bare_kind, anchors, "credential_aware", memo
        )[1]
    )


def _scan_preserved_list_tail(
    text: str,
    elem_pos: int,
    bare_kind: str,
    wrapper: _QuoteFrame | None,
    frame_start: int,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> tuple[str, int]:
    """Walk a chain of already-redacted list elements starting at `elem_pos`.
    Returns `("all", end)` or `("unredacted", start)`."""
    query_field = _bare_query_field(bare_kind)
    last_end = elem_pos
    while True:
        if text[elem_pos : elem_pos + 1] == ",":
            nxt = _comma_ows_list_continuation(
                text,
                elem_pos,
                _STRICT_COMMA_OWS_LIST,
                anchors,
                query_field,
                False,
                memo,
                None,
                wrapper,
                policy="scheme_correlation",
            )
            if nxt is None:
                return ("all", last_end)
            elem_pos = nxt
            continue
        quote_frame = _auth_param_quote_frame(text, elem_pos)
        if quote_frame is not None:
            frame, open_len = quote_frame
            content_start = elem_pos + open_len
            outcome, close_pos = _scan_auth_quote_closer(
                text,
                content_start,
                frame[0],
                frame[1],
                query_field,
                memo.quote_closer,
            )
            if outcome == "closed" and _is_preserved_quoted_element(
                text, content_start, close_pos
            ):
                closer_end = close_pos + _auth_frame_closer_len(frame[0])
                after = _skip_hspace(text, closer_end)
                if text[after : after + 1] == ",":
                    nxt = _comma_ows_list_continuation(
                        text,
                        after,
                        _STRICT_COMMA_OWS_LIST,
                        anchors,
                        query_field,
                        False,
                        memo,
                        None,
                        wrapper,
                        policy="scheme_correlation",
                    )
                    if nxt is None:
                        return ("all", closer_end)
                    last_end = closer_end
                    elem_pos = nxt
                    continue
                if _is_clean_preserved_list_tail(
                    text, after, bare_kind, wrapper, anchors, memo
                ):
                    return ("all", closer_end)
                return ("unredacted", elem_pos)
            return ("unredacted", elem_pos)
        preserved_end = _strict_preserved_prefix_end(
            text, elem_pos, anchors, query_field, memo
        )
        if preserved_end is not None:
            after = _skip_hspace(text, preserved_end)
            if text[after : after + 1] == ",":
                nxt = _comma_ows_list_continuation(
                    text,
                    after,
                    _STRICT_COMMA_OWS_LIST,
                    anchors,
                    query_field,
                    False,
                    memo,
                    None,
                    wrapper,
                    policy="scheme_correlation",
                )
                if nxt is None:
                    return ("all", preserved_end)
                last_end = preserved_end
                elem_pos = nxt
                continue
            if _is_clean_preserved_list_tail(
                text, after, bare_kind, wrapper, anchors, memo
            ):
                return ("all", preserved_end)
            return ("unredacted", elem_pos)
        return ("unredacted", elem_pos)


def _strict_preserved_list_tail_start(
    text: str,
    elem_pos: int,
    bare_kind: str,
    wrapper: _QuoteFrame | None,
    frame_start: int,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> int | None:
    kind, start = _scan_preserved_list_tail(
        text, elem_pos, bare_kind, wrapper, frame_start, anchors, memo
    )
    return start if kind == "unredacted" else None


def _strict_preserved_prefix_end(
    text: str,
    start: int,
    anchors: _PreservedAnchors,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> int | None:
    """The end of an already-redacted value prefix at `start`: an exact `***`
    or a `scrub_secrets` correlation token that closes at a value boundary
    stays visible."""

    def escaped_outer_boundary(pos: int) -> bool:
        quote_frame = _quote_frame_at(text, pos)
        return quote_frame is not None and _is_json_outer_quote_closer(
            text, pos + quote_frame[1] - 1, memo.quote_closer
        )

    if text.startswith("***", start) and (
        _is_strict_value_boundary(text, start + 3)
        or _is_anchor_at(text, start + 3, anchors, query_field, memo)
        or escaped_outer_boundary(start + 3)
    ):
        return start + 3
    token_end = _correlation_token_end(text, start)
    if token_end is not None and (
        _is_strict_value_boundary(text, token_end)
        or escaped_outer_boundary(token_end)
    ):
        return token_end
    return None


def _preserved_tail_is_already_redacted(
    text: str,
    pos: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether `pos` starts an already-redacted preserved tail with no guarded
    suffix after any following separator, status, or whitespace."""
    if _redacted_tail_token_end(text, pos) is None:
        return False
    return (
        _prose_tail_clean_end(
            text, pos, bare_kind, anchors, "credential_aware", memo
        )
        is not None
    )


def _preserved_tail_verdict(
    text: str,
    pos: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    mode: str,
    memo: _AnchorScanMemo,
) -> tuple[bool, bool]:
    """Classification of the suffix after a preserved `***` or correlation
    token: `(clean_redacted, rejected)`."""
    clean_redacted = _preserved_tail_is_already_redacted(
        text, pos, bare_kind, anchors, memo
    )
    policy = (
        "inactive_reserved" if mode == "legacy_residual" else "scheme_correlation"
    )
    legacy_marker = mode == "legacy_residual" and (
        text.startswith("***", pos) or _correlation_token_end(text, pos) is not None
    )
    rejected = _prose_tail_has_guarded_separator(
        text, pos, bare_kind, anchors, mode, memo
    ) or (
        not clean_redacted
        and (
            legacy_marker
            or _tail_guard_rejects(text, pos, bare_kind, anchors, policy, memo)
        )
    )
    return clean_redacted, rejected


def _is_comma_ows_empty_span(slice: str) -> bool:
    """Whether `slice` holds no credential at all, only list separators and
    whitespace, so masking it would fabricate a `***`."""
    return all(ch == "," or ch.isspace() for ch in slice)


def _checked_comma_ows_list_span(
    text: str, span: tuple[int, int]
) -> tuple[int, int] | None:
    """Drop a comma-OWS list span that only covers list separators and
    whitespace before applying `_checked_auth_span`'s own fixed-point rule."""
    if _is_comma_ows_empty_span(text[span[0] : span[1]]):
        return None
    return _checked_auth_span(text, span)


def _strict_comma_ows_list_value(
    text: str,
    value_start: int,
    frame_start: int,
    bare_kind: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    *,
    reclassified_wrapper: _QuoteFrame | None = None,
    enclosing_wrapper: _QuoteFrame | None = None,
) -> tuple[int, int] | None:
    """The bare strict value span of a header value no scheme vouches for: a
    leading `***` or `scrub_secrets` correlation token at a clean value boundary
    is the already-redacted form and stays visible. A whitespace-only suffix or
    outer frame closer stays unchanged; otherwise the clean boundary stays and
    the remaining value masks to its terminator.

    The value walks the RFC 9110 comma-OWS list of `comma_ows_list`, so a
    preserved prefix traverses the rest of the list and trailing elements mask
    while the prefix and any later redacted element survive as one-round fixed
    points. Every step moves `start` forward, so the traversal stays linear."""
    query_field = _bare_query_field(bare_kind)
    uri_query = bare_kind == _BARE_KIND_URI_QUERY
    preserved = _strict_preserved_prefix_end(
        text, value_start, anchors, query_field, memo
    )
    start = value_start if preserved is None else preserved
    wrapper = reclassified_wrapper or enclosing_wrapper
    preserved_next = text[start : start + 1]
    preserved_prefix = start > value_start
    correlation_prefix = preserved_prefix and not text.startswith(
        "***", value_start
    )
    # A following guarded tail must not become a preserved one-field span at
    # a separator: evaluate `SchemeCorrelation` over `&`, compact `,`/`;`, and
    # whitespace tails before accepting the prefix, then use the colon tail
    # geometry so a credential-bearing glued suffix stays in the fail-closed
    # edit. A clean query `&`/`,`/`;` still ends the value.
    preserved_tail_position: int | None = None
    if preserved_prefix:
        if preserved_next and preserved_next.isspace():
            preserved_tail_position = _skip_python_non_eol_space(text, start)
        elif preserved_next in ("&", ",", ";"):
            preserved_tail_position = _skip_python_non_eol_space(text, start + 1)
    preserved_tail_clean_redacted = False
    preserved_tail_rejected = False
    preserved_mode = (
        "legacy_residual"
        if preserved_prefix and not correlation_prefix
        else "credential_aware"
    )
    if preserved_tail_position is not None:
        (
            preserved_tail_clean_redacted,
            preserved_tail_rejected,
        ) = _preserved_tail_verdict(
            text, preserved_tail_position, bare_kind, anchors, preserved_mode, memo
        )
    guarded_preserved_tail = preserved_tail_rejected or (
        uri_query
        and correlation_prefix
        and (
            (bool(preserved_next) and preserved_next.isspace())
            or (
                preserved_next in (",", ";")
                and _is_strict_record_tail(text, start + 1)
            )
        )
    )
    if uri_query and start > value_start and not guarded_preserved_tail:
        nxt = preserved_next
        if (
            nxt == ""
            or nxt.isspace()
            or nxt == "&"
            or preserved_tail_clean_redacted
            or (
                nxt in ",;"
                and _is_strict_record_tail(text, start + 1)
            )
            or (
                nxt in ")]>}"
                and _strict_frame_run_glued_content_start(
                    text, start, query_field, anchors, memo
                )
                is None
            )
        ):
            return None
        end = _strict_value_end_scan(
            text,
            start,
            _STRICT_COMMA_URI_QUERY,
            query_field,
            anchors,
            memo,
            None,
            wrapper,
            field_start=frame_start,
            policy="scheme_correlation",
        )
        if end <= start:
            return None
        return _checked_comma_ows_list_span(text, (start + 1, end))
    if guarded_preserved_tail:
        bare_kind = _BARE_KIND_COLON
    query_field = _bare_query_field(bare_kind)
    if start > value_start:
        quote_frame = _quote_frame_at(text, start)
        if quote_frame is not None and _is_json_outer_quote_closer(
            text, start + quote_frame[1] - 1, memo.quote_closer
        ):
            return None
        after_ws = _skip_hspace(text, start)
        if after_ws < len(text) and text[after_ws] == ",":
            next_elem = _comma_ows_list_continuation(
                text,
                after_ws,
                _STRICT_COMMA_OWS_LIST,
                anchors,
                query_field,
                False,
                memo,
                None,
                wrapper,
                policy="scheme_correlation",
            )
            if next_elem is None:
                return None
            kind, next_elem = _scan_preserved_list_tail(
                text,
                next_elem,
                bare_kind,
                wrapper,
                frame_start,
                anchors,
                memo,
            )
            if kind == "all":
                return None
            end = _strict_value_end_scan(
                text,
                next_elem,
                _STRICT_COMMA_OWS_LIST,
                query_field,
                anchors,
                memo,
                None,
                wrapper,
                field_start=frame_start,
                policy="scheme_correlation",
            )
            return _checked_comma_ows_list_span(text, (next_elem, end))
    if start > value_start:
        if (
            start < len(text)
            and text[start] in " \t"
            and not _is_strict_field_start(
                text, start, anchors, query_field, memo
            )
        ):
            end = _strict_bare_content_end_with_mode(
                text,
                _skip_hspace(text, start),
                query_field,
                _STRICT_COMMA_OWS_LIST,
                anchors,
                memo,
                frame_start,
                _ROLE_AFTER_RESOLVED_PREFIX,
                reclassified_wrapper=reclassified_wrapper,
                enclosing_wrapper=enclosing_wrapper,
                policy="scheme_correlation",
            )
        else:
            scan_start = start + 1 if uri_query and guarded_preserved_tail else start
            end = _strict_value_end_scan(
                text,
                scan_start,
                _STRICT_COMMA_OWS_LIST,
                query_field,
                anchors,
                memo,
                None,
                wrapper,
                field_start=frame_start,
                policy="scheme_correlation",
            )
    else:
        end = _strict_bare_content_end_with_mode(
            text,
            start,
            query_field,
            _STRICT_COMMA_URI_QUERY if uri_query else _STRICT_COMMA_OWS_LIST,
            anchors,
            memo,
            frame_start,
            _ROLE_INITIAL,
            reclassified_wrapper=reclassified_wrapper,
            enclosing_wrapper=enclosing_wrapper,
            policy=(
                "scheme_correlation" if uri_query else "structural_landing"
            ),
        )
    if _is_comma_ows_empty_span(text[start:end]):
        return None
    if start > value_start and start < end:
        # Keep the clean boundary between a preserved prefix and the mask.
        # Consuming it would glue the two together, and the next chain round
        # would no longer recognize (and would destroy) a correlation token.
        start += 1
    return _checked_comma_ows_list_span(text, (start, end))


def _strict_structural_empty_quote_content_start(
    text: str,
    closer_end: int,
    frame: tuple[str, str],
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    context: _StrictFrameContext,
) -> int | None:
    """The content byte after an immediate empty quote, or `None` when its tail
    is structurally clean."""
    n = len(text)
    if closer_end >= n or text[closer_end] in "\r\n":
        return None
    kind, quote = frame
    if _is_frame_json_outer_quote_closer(
        text, closer_end, kind, quote, memo.quote_closer
    ):
        return None
    if text[closer_end] in ",;" and _is_following_json_sibling(
        text, closer_end + 1, query_field, False, memo.quote_closer, True
    ):
        return None
    after_ws = _skip_python_non_eol_space(text, closer_end)
    if after_ws > closer_end and _is_strict_field_or_delegable_anchor_at(
        text, after_ws, anchors, query_field, memo
    ):
        return None
    kind, at = _frame_run_scan(
        text, closer_end, True, query_field, anchors, memo, context
    )
    return at if kind == "content" else None


def _bracket_led_uri_query_end(text: str, start: int) -> int | None:
    """End of a URI-query value opening with a balanced bracket run,
    including the matching closer so a bracket-bearing replacement is a fixed
    point."""
    openers = {"[": "]", "(": ")", "{": "}"}
    if start >= len(text) or text[start] not in openers:
        return None
    stack = [openers[text[start]]]
    i = start + 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in "\r\n":
            return None
        if ch in openers:
            stack.append(openers[ch])
        elif ch in ")]}":
            if not stack or stack.pop() != ch:
                return None
            if not stack:
                return i + 1
        elif ch in "\"'":
            quote = ch
            i += 1
            while i < n:
                q = text[i]
                if q in "\r\n":
                    return None
                if q == "\\":
                    i += 2
                    continue
                if q == quote:
                    break
                i += 1
            if i >= n:
                return None
        i += 1
    return None


def _strict_bare_content_end_with_mode(
    text: str,
    start: int,
    query_field: bool,
    comma_mode: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    frame_start: int,
    role: Role,
    *,
    reclassified_wrapper: _QuoteFrame | None = None,
    enclosing_wrapper: _QuoteFrame | None = None,
    policy: str = "none",
) -> int:
    if start >= len(text) or text[start] in "\r\n":
        return start
    context = _StrictFrameContext(
        frame_start=frame_start,
        role=role,
        comma_blocks_eq=(comma_mode == _STRICT_COMMA_UNKNOWN_SCHEME_OWS_LIST),
    )
    wrapper = (
        reclassified_wrapper
        if reclassified_wrapper is not None
        else enclosing_wrapper
    )

    # A raw-string wrapper only bounds the value; it must not pull a later
    # list separator or preserved escaped opener back into the mask.
    raw_wrapper = (
        _raw_string_wrapper_quote_frame(text, frame_start, False) is not None
    )
    serialized_wrapper = frame_start in memo.serialized_wrapper_arities

    def clamp_tail(end: int) -> int:
        if wrapper is None:
            return end
        bare_kind = (
            _BARE_KIND_URI_QUERY
            if comma_mode == _STRICT_COMMA_URI_QUERY
            else _bare_kind_from_query_field(query_field)
        )
        resolved = _clamp_wrapper_quote_end(
            text,
            start,
            end if raw_wrapper or serialized_wrapper else _wrapper_scan_limit(text, start),
            wrapper,
            frame_start,
            bare_kind,
            anchors,
            memo,
        )
        return end if resolved is None else resolved

    pair = _immediate_empty_quote_pair_at(text, start)
    if pair is not None:
        frame, _, closer_end = pair
        content_start = _strict_structural_empty_quote_content_start(
            text,
            closer_end,
            frame,
            query_field,
            anchors,
            memo,
            context,
        )
        if content_start is None:
            # An unknown scheme owns its immediate empty pair even when a
            # following field is clean; other roles leave the empty frame.
            if (
                role == _ROLE_INITIAL
                and comma_mode == _STRICT_COMMA_UNKNOWN_SCHEME_OWS_LIST
            ):
                return closer_end
            return start
        end = _strict_value_end_scan(
            text,
            content_start,
            comma_mode,
            query_field,
            anchors,
            memo,
            None,
            wrapper,
            field_start=frame_start,
            policy=policy,
        )
        return clamp_tail(end)
    if role == _ROLE_INITIAL and reclassified_wrapper is not None:
        quote_at = _quote_frame_at(text, start)
        if quote_at is not None and quote_at[0] == reclassified_wrapper:
            scan_start = start + quote_at[1]
            end = _strict_value_end_scan(
                text,
                scan_start,
                comma_mode,
                query_field,
                anchors,
                memo,
                None,
                wrapper,
                field_start=frame_start,
                policy=policy,
            )
            return clamp_tail(end)
    quote_frame = _auth_param_quote_frame(text, start)
    if quote_frame is not None:
        frame, open_len = quote_frame
        kind, quote = frame
        content = start + open_len
        if _is_strict_known_scheme_quote_empty(
            text,
            content,
            frame,
            frame_start,
            query_field,
            anchors,
            memo,
        ):
            return start
        closer = _find_auth_quote_closer(
            text, content, kind, quote, query_field, memo.quote_closer
        )
        if closer is not None:
            scan_from = closer + _auth_frame_closer_len(kind)
            delimiter_start = _enclosing_json_quote_delimiter_start(
                text, scan_from, memo.quote_closer
            )
            if delimiter_start is not None:
                scan_from = delimiter_start
        else:
            outer_content = _strict_outer_frame_content_start(
                text, content, query_field, anchors, memo, None
            )
            scan_from = content if outer_content is None else outer_content
        return clamp_tail(
            _strict_value_end_scan(
                text,
                scan_from,
                comma_mode,
                query_field,
                anchors,
                memo,
                None,
                wrapper,
                field_start=frame_start,
                policy=policy,
            )
        )
    def resume(start: int) -> int:
        tail = _strict_frame_tail_scan_start(
            text, start, query_field, anchors, memo, context
        )
        if tail[0] == "clean_start":
            return start
        end = _strict_value_end_scan(
            text,
            tail[1],
            comma_mode,
            query_field,
            anchors,
            memo,
            None,
            wrapper,
            field_start=frame_start,
            policy=policy,
        )
        return clamp_tail(end)

    ch = text[start]
    if ch == "&":
        if query_field:
            return start
        return resume(start)
    if ch in ")]}>":
        if comma_mode == _STRICT_COMMA_URI_QUERY:
            content = _strict_frame_run_glued_content_start(
                text, start, query_field, anchors, memo
            )
            if content is None:
                return start
            return clamp_tail(
                _strict_value_end_scan(
                    text,
                    content,
                    comma_mode,
                    query_field,
                    anchors,
                    memo,
                    None,
                    wrapper,
                    field_start=frame_start,
                    policy=policy,
                )
            )
        return resume(start)
    if ch == ";" and role == _ROLE_INITIAL:
        if comma_mode == _STRICT_COMMA_URI_QUERY:
            return clamp_tail(
                _strict_value_end_scan(
                    text,
                    start,
                    comma_mode,
                    query_field,
                    anchors,
                    memo,
                    None,
                    wrapper,
                    field_start=frame_start,
                    policy=policy,
                )
            )
        immediate_query_field = (
            not query_field
            and start + 1 < len(text)
            and text[start + 1] == "&"
            and _is_strict_field_or_delegable_anchor_at(
                text, start + 2, anchors, query_field, memo
            )
        )
        if immediate_query_field:
            return clamp_tail(
                _strict_value_end_scan(
                    text,
                    start,
                    comma_mode,
                    query_field,
                    anchors,
                    memo,
                    frame_start,
                    wrapper,
                    field_start=frame_start,
                    policy=policy,
                )
            )
        return resume(start)
    if comma_mode == _STRICT_COMMA_URI_QUERY and ch in "[({":
        bracket_end = _bracket_led_uri_query_end(text, start)
        if bracket_end is not None:
            return clamp_tail(bracket_end)
    return clamp_tail(
        _strict_value_end_scan(
            text,
            start,
            comma_mode,
            query_field,
            anchors,
            memo,
            frame_start if role == _ROLE_INITIAL else None,
            wrapper,
            field_start=frame_start,
            policy=policy,
        )
    )


def _advance_frame_content_start(
    text: str,
    content: int,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> int:
    """Resume a fail-closed value scan after a content-opening quote frame."""
    qf = _auth_param_quote_frame(text, content)
    if qf is None:
        return content
    frame, open_len = qf
    kind, quote = frame
    closer = _find_auth_quote_closer(
        text, content + open_len, kind, quote, query_field, memo.quote_closer
    )
    if closer is None:
        return content + open_len
    return closer + _auth_frame_closer_len(kind)


def _strict_frame_tail_scan_start(
    text: str,
    start: int,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    context: _StrictFrameContext | None,
) -> tuple[str, int] | tuple[str, int, int]:
    """Return `("content", scan)`, `("clean_start", end)`, or
    `("clean_after_quote", resume, end)` so clean tails carry their endpoint."""
    state = _FrameRunScanState()
    kind, scan = _frame_run_scan_with_state(
        text, start, True, query_field, anchors, memo, context, state
    )
    if kind == "clean":
        return ("clean_start", scan)
    while True:
        after_quote = _advance_frame_content_start(text, scan, query_field, memo)
        if after_quote == scan:
            return ("content", scan)
        kind, following = _frame_run_scan_with_state(
            text, after_quote, True, query_field, anchors, memo, context, state
        )
        if kind == "clean":
            return ("clean_after_quote", after_quote, following)
        scan = following


def _strict_frame_tail_consume(
    tail: tuple[str, int] | tuple[str, int, int],
    i: int,
    clean_tail_until: int,
) -> tuple[int | None, int]:
    kind = tail[0]
    if kind == "clean_start":
        return None, max(clean_tail_until, tail[1], i + 1)
    if kind == "clean_after_quote":
        return tail[1], max(clean_tail_until, tail[2])
    return tail[1], clean_tail_until


def _strict_frame_tail_continuation(
    tail: tuple[str, int] | tuple[str, int, int],
) -> int | None:
    if tail[0] in ("content", "clean_after_quote"):
        return tail[1]
    return None


def _skip_python_non_eol_space(text: str, i: int) -> int:
    n = len(text)
    while i < n and text[i] not in "\r\n" and text[i].isspace():
        i += 1
    return i


def _skip_uri_query_leading_space(text: str, i: int) -> int:
    """Skip leading Python non-EOL whitespace and odd-run literal escapes."""
    while True:
        nxt = _skip_python_non_eol_space(text, i)
        if nxt > i:
            i = nxt
        end = _literal_whitespace_escape_end(text, i)
        if end is not None:
            i = end
            continue
        return i


def _enclosing_json_quote_delimiter_start(
    text: str, at: int, memo: _QuoteCloserMemo
) -> int | None:
    if not _is_json_outer_quote_closer(text, at, memo):
        return None
    while at > 0 and text[at - 1] == "\\":
        at -= 1
    return at


def _is_enclosing_json_quote_after_quoted_element(
    text: str, at: int, start: int, memo: _QuoteCloserMemo
) -> bool:
    if at + 1 >= len(text) or text[at + 1] not in "\"'":
        return False
    before = at
    while before > start and text[before - 1] in " \t":
        before -= 1
    return (
        before > start
        and text[before - 1] in "\"'"
        and _is_json_outer_quote_closer(text, at + 1, memo)
    )


def _strict_value_end_scan(
    text: str,
    start: int,
    comma_mode: str,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    initial_frame_start: int | None,
    wrapper: _QuoteFrame | None,
    *,
    field_start: int | None = None,
    watermark: _CleanTailWatermark | None = None,
    policy: str = "none",
) -> int:
    """The exclusive end of a bare strict header value from `start`."""
    n = len(text)
    uri_query = comma_mode == _STRICT_COMMA_URI_QUERY
    bare_kind = (
        _BARE_KIND_URI_QUERY
        if uri_query
        else _bare_kind_from_query_field(query_field)
    )
    watermark = watermark if watermark is not None else _CleanTailWatermark()

    if not memo.anchor_probe_stop and _is_anchor_at(
        text, start, anchors, query_field, memo
    ):
        return start
    start_reserved = not memo.anchor_probe_stop and _is_reserved_anchor_shape_at(
        text, start
    )
    fail_closed_anchor_start = start_reserved
    guarded_amp_tail = False
    if text.startswith("***", start) and _is_anchor_at(
        text, start + 3, anchors, query_field, memo
    ):
        return start + 3
    i = start
    open_quote: tuple[str, str] | None = None
    while i < n:
        if text[i] == "\\" and _is_enclosing_json_quote_after_quoted_element(
            text, i, start, memo.quote_closer
        ):
            return i
        if open_quote is not None:
            ch = text[i]
            if ch in "\r\n":
                return i
            if ch == "\\":
                if i + 1 >= n or text[i + 1] in "\r\n":
                    return i
                i += 2
                continue
        if comma_mode == _STRICT_COMMA_LEGACY_OWS_LIST and _legacy_empty_known_scheme_header_at(
            text, i, memo
        ):
            return i
        ch = text[i]
        if wrapper is not None and _matches_wrapper_closer_at(
            text, i, wrapper, query_field, memo.quote_closer
        ):
            return i
        if (
            comma_mode in (_STRICT_COMMA_OWS_LIST, _STRICT_COMMA_UNKNOWN_SCHEME_OWS_LIST)
            and open_quote is None
            and _is_quoted_element_start(text, i, start)
        ):
            serialized_frame = _serialized_list_quote_frame(text, i)
            if serialized_frame is not None:
                quote, arity = serialized_frame
                encoded_end = (
                    None
                    if field_start is None
                    else _cookie_encoded_frame_content_end(text, i, field_start, memo)
                )
                if encoded_end is not None:
                    element_end = None
                    for stride in (arity + 1, arity + 2):
                        element_end = _wrapper_json_string_end_with_stride(
                            text, i, quote, arity, stride
                        )
                        if element_end is not None:
                            break
                    if element_end is not None:
                        i = element_end
                        delimiter_start = _enclosing_json_quote_delimiter_start(
                            text, i, memo.quote_closer
                        )
                        if delimiter_start is not None:
                            return delimiter_start
                        if _is_anchor_at(text, i, anchors, query_field, memo):
                            return i
                        if _is_reserved_anchor_shape_at(text, i):
                            fail_closed_anchor_start = True
                        continue
                    return encoded_end
            quote_frame = _auth_param_quote_frame(text, i)
            if quote_frame is not None:
                inner_frame, open_len = quote_frame
                before = i
                while before > 0 and text[before - 1] in " \t":
                    before -= 1
                if _is_comma_list_outer_quote_closer(
                    text,
                    i + open_len,
                    inner_frame,
                    wrapper,
                    before > 0 and text[before - 1] == ",",
                    query_field,
                    anchors,
                    memo,
                ):
                    return i
                scan_kind, scan_pos = _scan_quoted_element_closer(
                    text,
                    i + open_len,
                    inner_frame,
                    wrapper,
                    query_field,
                    memo,
                )
                if scan_kind == "closed":
                    i = scan_pos
                    delimiter_start = _enclosing_json_quote_delimiter_start(
                        text, i, memo.quote_closer
                    )
                    if delimiter_start is not None:
                        return delimiter_start
                    if _is_anchor_at(text, i, anchors, query_field, memo):
                        return i
                    if _is_reserved_anchor_shape_at(text, i):
                        fail_closed_anchor_start = True
                    separator = _known_scheme_separator(text, i)
                    if separator is not None:
                        cred_start = separator[1]
                        known_end = _strict_known_scheme_bare_fail_closed_end(
                            text,
                            cred_start,
                            query_field,
                            anchors,
                            memo,
                            frame_start=field_start,
                            wrapper=wrapper,
                            bare_kind=bare_kind,
                        )
                        if known_end > i:
                            i = known_end
                    continue
                i = scan_pos
                delimiter_start = _enclosing_json_quote_delimiter_start(
                    text, i, memo.quote_closer
                )
                return i if delimiter_start is None else delimiter_start
        if fail_closed_anchor_start and ch in ")]}>":
            decision, next_pos = _handoff_tail_transition(text, i, query_field, memo)
            if decision == "accept":
                return i
            if decision == "reject":
                i += 1
                continue
            assert next_pos is not None
            i = next_pos
            continue
        if ch in "\r\n":
            return i
        if ch == "&":
            clean_record_end = _clean_auth_record_tail_end(
                text, i, query_field, anchors, memo
            )
            separator_policy = _separator_tail_guard_policy(policy)
            query_guard_policy = (
                "scheme_correlation"
                if query_field and policy == "structural_landing"
                else separator_policy
            )
            guard_rejected = (
                query_field
                and policy != "none"
                and _tail_guard_rejects(
                    text,
                    _skip_python_non_eol_space(text, i + 1),
                    bare_kind,
                    anchors,
                    query_guard_policy,
                    memo,
                )
            ) or (
                clean_record_end is not None
                and _tail_guard_rejects(
                    text,
                    clean_record_end,
                    bare_kind,
                    anchors,
                    query_guard_policy,
                    memo,
                )
            )
            clean_record_tail = clean_record_end is not None and not guard_rejected
            tail_field = _is_strict_field_or_delegable_anchor_at(
                text, i + 1, anchors, query_field, memo
            )
            if policy == "unclosed_quoted":
                query_amp_boundary = False
            elif not query_field:
                query_amp_boundary = clean_record_tail or tail_field
            elif policy == "none":
                query_amp_boundary = True
            elif policy == "structural_landing":
                query_amp_boundary = (
                    not guard_rejected
                    and open_quote is None
                    and (
                        tail_field
                        or (
                            not fail_closed_anchor_start
                            or (start_reserved and not guarded_amp_tail)
                        )
                    )
                )
            elif comma_mode == _STRICT_COMMA_UNKNOWN_SCHEME_OWS_LIST:
                query_amp_boundary = (
                    not guard_rejected
                    and open_quote is None
                    and (tail_field or not fail_closed_anchor_start)
                )
            else:
                query_amp_boundary = (
                    not guard_rejected
                    and open_quote is None
                    and (
                        i == start
                        or tail_field
                        or not any(
                            c.isspace() or c in ",;:\"'\\])}>"
                            for c in text[start:i]
                        )
                    )
                )
            if query_amp_boundary:
                return i
            if guard_rejected or _is_reserved_anchor_shape_at(text, i + 1):
                fail_closed_anchor_start = True
                guarded_amp_tail = True
            if i >= watermark.until:
                next_pos, watermark.until = _strict_frame_tail_consume(
                    _strict_frame_tail_scan_start(
                        text, i, query_field, anchors, memo, None
                    ),
                    i,
                    watermark.until,
                )
                if next_pos is not None:
                    i = next_pos
                    continue
            if comma_mode == _STRICT_COMMA_UNKNOWN_SCHEME_OWS_LIST:
                content = _strict_frame_run_glued_content_start(
                    text, i, query_field, anchors, memo
                )
                if content is not None:
                    i = content
                    continue
            i += 1
            continue
        if ch in ')]}>':
            content = _strict_frame_run_glued_content_start(
                text, i, query_field, anchors, memo
            )
            if content is not None:
                i = content
                continue
            if policy == "unclosed_quoted":
                while i < n and text[i] in ')]}>':
                    i += 1
                fail_closed_anchor_start = True
                continue
            if (
                _classify_landing_tail(
                    text,
                    i,
                    bare_kind,
                    anchors,
                    policy,
                    _tail_suffix_mode(policy),
                    memo,
                )[0]
                == "reject"
            ):
                while i < n and text[i] in ')]}>':
                    i += 1
                fail_closed_anchor_start = True
                continue
            return i
        if ch in "\"'":
            if comma_mode in (
                _STRICT_COMMA_OWS_LIST,
                _STRICT_COMMA_LEGACY_OWS_LIST,
            ):
                if open_quote == ("inline", ch):
                    open_quote = None
                    i += 1
                    if _is_anchor_at(text, i, anchors, query_field, memo):
                        return i
                    if _is_reserved_anchor_shape_at(text, i):
                        fail_closed_anchor_start = True
                    separator = _known_scheme_separator(text, i)
                    if separator is not None:
                        cred_start = separator[1]
                        known_end = _strict_known_scheme_bare_fail_closed_end(
                            text,
                            cred_start,
                            query_field,
                            anchors,
                            memo,
                            frame_start=field_start,
                            wrapper=wrapper,
                            bare_kind=bare_kind,
                        )
                        if known_end > i:
                            i = known_end
                    continue
                if not _is_strict_outer_quote_closer_with_kind(
                    text, i + 1, bare_kind, memo, anchors
                ):
                    if open_quote is None:
                        open_quote = ("inline", ch)
                    i += 1
                    if _is_anchor_at(text, i, anchors, query_field, memo):
                        return i
                    if _is_reserved_anchor_shape_at(text, i):
                        fail_closed_anchor_start = True
                    continue
            elif comma_mode in (
                _STRICT_COMMA_UNKNOWN_SCHEME_OWS_LIST,
                _STRICT_COMMA_URI_QUERY,
            ):
                if uri_query and _is_json_outer_quote_closer(
                    text, i, memo.quote_closer
                ):
                    return i
                if open_quote == ("inline", ch):
                    open_quote = None
                    i += 1
                    if _is_anchor_at(text, i, anchors, query_field, memo):
                        return i
                    if _is_reserved_anchor_shape_at(text, i):
                        fail_closed_anchor_start = True
                    separator = _known_scheme_separator(text, i)
                    if separator is not None:
                        cred_start = separator[1]
                        known_end = _strict_known_scheme_bare_fail_closed_end(
                            text,
                            cred_start,
                            query_field,
                            anchors,
                            memo,
                            frame_start=field_start,
                            wrapper=wrapper,
                            bare_kind=bare_kind,
                        )
                        if known_end > i:
                            i = known_end
                    continue
                if not _is_strict_outer_quote_closer_with_kind(
                    text, i + 1, bare_kind, memo, anchors
                ) or (
                    open_quote is not None and not _strict_record_ends_at(text, i + 1)
                ):
                    if open_quote is None:
                        open_quote = ("inline", ch)
                    i += 1
                    if _is_anchor_at(text, i, anchors, query_field, memo):
                        return i
                    if _is_reserved_anchor_shape_at(text, i):
                        fail_closed_anchor_start = True
                    continue
            return i
        if ch == ",":
            if comma_mode == _STRICT_COMMA_RECORD_TAIL:
                clean_record_end = _clean_auth_record_tail_end(
                    text, i, query_field, anchors, memo
                )
                guard_rejected = clean_record_end is not None and _tail_guard_rejects(
                    text,
                    clean_record_end,
                    bare_kind,
                    anchors,
                    _separator_tail_guard_policy(policy),
                    memo,
                )
                clean_record_tail = clean_record_end is not None and not guard_rejected
                if clean_record_tail or _is_anchor_at(
                    text, i + 1, anchors, query_field, memo
                ):
                    return i
                if guard_rejected or _is_reserved_anchor_shape_at(text, i + 1):
                    fail_closed_anchor_start = True
                if i >= watermark.until:
                    next_pos, watermark.until = _strict_frame_tail_consume(
                        _strict_frame_tail_scan_start(
                            text, i, query_field, anchors, memo, None
                        ),
                        i,
                        watermark.until,
                    )
                    if next_pos is not None:
                        i = next_pos
                        continue
            elif comma_mode == _STRICT_COMMA_URI_QUERY:
                clean_record_end = _clean_auth_record_tail_end(
                    text, i, query_field, anchors, memo
                )
                guard_rejected = clean_record_end is not None and _tail_guard_rejects(
                    text,
                    clean_record_end,
                    bare_kind,
                    anchors,
                    _separator_tail_guard_policy(policy),
                    memo,
                )
                if (
                    clean_record_end is not None
                    and not guard_rejected
                ) or _is_anchor_at(text, i + 1, anchors, query_field, memo):
                    return i
                if guard_rejected:
                    fail_closed_anchor_start = True
            else:
                nxt = _comma_ows_list_continuation(
                    text,
                    i,
                    comma_mode,
                    anchors,
                    query_field,
                    fail_closed_anchor_start,
                    memo,
                    initial_frame_start if i == start else None,
                    wrapper,
                    policy=policy,
                )
                if nxt is None:
                    return i
                open_quote = None
                if _is_reserved_anchor_shape_at(text, nxt):
                    fail_closed_anchor_start = True
                if (
                    comma_mode == _STRICT_COMMA_UNKNOWN_SCHEME_OWS_LIST
                    and not _is_glued_eq_padding_before_hspace(text, nxt)
                ):
                    param_kind, param_pos = _classify_auth_param_start(text, nxt)
                    if param_kind == "valid":
                        i = _auth_param_list_end_detailed(
                            text, nxt, query_field, memo.quote_closer
                        )[0]
                        continue
                    if param_kind == "malformed":
                        return _auth_bare_fail_closed_end(text, param_pos, query_field)
                i = nxt
                continue
        if ch == ";":
            if comma_mode == _STRICT_COMMA_URI_QUERY:
                clean_record_end = _clean_auth_record_tail_end(
                    text, i, query_field, anchors, memo
                )
                guard_rejected = clean_record_end is not None and _tail_guard_rejects(
                    text,
                    clean_record_end,
                    bare_kind,
                    anchors,
                    _separator_tail_guard_policy(policy),
                    memo,
                )
                if (
                    clean_record_end is not None and not guard_rejected
                ) or _is_anchor_at(text, i + 1, anchors, query_field, memo):
                    return i
                if guard_rejected:
                    fail_closed_anchor_start = True
            else:
                nxt = _skip_hspace(text, i + 1)
                had_ows = nxt > i + 1
                if (
                    nxt >= n
                    or text[nxt] in "\r\n"
                    or _is_anchor_at(text, nxt, anchors, query_field, memo)
                    or (
                        had_ows
                        and _is_strict_field_or_delegable_anchor_at(
                            text, nxt, anchors, query_field, memo
                        )
                    )
                ):
                    return i
                if _is_reserved_anchor_shape_at(text, nxt):
                    fail_closed_anchor_start = True
                if i >= watermark.until:
                    clean_end = _clean_auth_record_tail_end(
                        text, i, query_field, anchors, memo
                    )
                    if clean_end is not None:
                        if _tail_guard_rejects(
                            text,
                            clean_end,
                            bare_kind,
                            anchors,
                            _separator_tail_guard_policy(policy),
                            memo,
                        ):
                            fail_closed_anchor_start = True
                        watermark.until = max(watermark.until, clean_end)
                    else:
                        next_pos, watermark.until = _strict_frame_tail_consume(
                            _strict_frame_tail_scan_start(
                                text, i, query_field, anchors, memo, None
                            ),
                            i,
                            watermark.until,
                        )
                        if next_pos is not None:
                            i = next_pos
                            continue
        elif ch in " \t":
            if uri_query and not fail_closed_anchor_start:
                nxt = _skip_python_non_eol_space(text, i)
                if policy in ("none", "structural_landing") or (
                    not _tail_guard_rejects(text, nxt, bare_kind, anchors, policy, memo)
                    and not _prose_tail_has_guarded_separator(
                        text,
                        nxt,
                        bare_kind,
                        anchors,
                        _tail_suffix_mode(policy),
                        memo,
                    )
                ):
                    return i
                fail_closed_anchor_start = True
            name_start = _skip_hspace(text, i)
            if _auth_header_scheme_suffix_start(text, start, i) is not None and not _is_anchor_at(
                text, name_start, anchors, query_field, memo
            ):
                param_kind, _param_pos = _classify_auth_param_start(text, name_start)
                if param_kind == "valid":
                    i = _auth_param_list_end_detailed(
                        text, name_start, query_field, memo.quote_closer
                    )[0]
                    continue
                if param_kind == "malformed":
                    i = name_start
                    continue
            if not fail_closed_anchor_start:
                if _is_strict_field_start(text, i, anchors, query_field, memo):
                    return i
                if _is_reserved_anchor_shape_at(text, name_start):
                    fail_closed_anchor_start = True
            if (
                text[name_start : name_start + 1] not in (",", ";")
                and i >= watermark.until
            ):
                clean_end = _clean_auth_whitespace_tail_end(
                    text,
                    i,
                    bare_kind,
                    anchors,
                    memo,
                    policy,
                )
                if clean_end is not None:
                    watermark.until = max(watermark.until, clean_end)
                else:
                    next_pos, watermark.until = _strict_frame_tail_consume(
                        _strict_frame_tail_scan_start(
                            text, i, query_field, anchors, memo, None
                        ),
                        i,
                        watermark.until,
                    )
                    if next_pos is not None:
                        i = next_pos
                        continue
            i = name_start
            continue
        elif ch == "\\":
            if query_field and text[i + 1 : i + 2] != "\\":
                # Check only the run's final backslash so even runs do not
                # rescan their prefix at every pair.
                run_start = _serialized_outer_quote_run_start(
                    text, i, start, memo.quote_closer
                )
                if run_start is not None:
                    return run_start
            if query_field and comma_mode == _STRICT_COMMA_RECORD_TAIL:
                frame = _auth_param_quote_frame(text, i)
                if frame is not None:
                    (_, _), open_len = frame
                    resume = _advance_frame_content_start(text, i, True, memo)
                    if resume == i + open_len:
                        newline_positions = (
                            text.find("\r", resume),
                            text.find("\n", resume),
                        )
                        return min(
                            (pos for pos in newline_positions if pos >= 0),
                            default=len(text),
                        )
                    i = resume
                    if _is_anchor_at(text, i, anchors, query_field, memo):
                        return i
                    if _is_reserved_anchor_shape_at(text, i):
                        fail_closed_anchor_start = True
                    continue
            atom_end = _literal_whitespace_escape_end(text, i)
            if atom_end is not None:
                letter = text[atom_end - 1]
                guarded = policy != "none" and _literal_escape_tail_rejects(
                    text, atom_end, bare_kind, anchors, memo
                )
                if guarded:
                    fail_closed_anchor_start = True
                    i = atom_end
                    continue
                scheme_end = i
                while scheme_end > start and text[scheme_end - 1] in " \t":
                    scheme_end -= 1
                if (
                    letter in "nr"
                    and policy != "none"
                    and _auth_header_scheme_suffix_start(text, start, scheme_end)
                    is not None
                ):
                    fail_closed_anchor_start = True
                    i = atom_end
                    continue
                clean_boundary = (
                    letter != "t"
                    or uri_query
                    or _is_anchor_at(
                        text,
                        _skip_auth_whitespace(text, atom_end),
                        anchors,
                        query_field,
                        memo,
                    )
                )
                if clean_boundary:
                    return i
                fail_closed_anchor_start = True
                i = atom_end
                continue
            run_end = i
            while run_end < n and text[run_end] == "\\":
                run_end += 1
            run_len = run_end - i
            if run_len > 1:
                i += run_len & ~1
                continue
            nxt = text[i + 1] if i + 1 < n else ""
            if nxt in "nr":
                return i
            if nxt == "t" and (
                uri_query
                or _is_anchor_at(text, i + 2, anchors, query_field, memo)
            ):
                return i
            if nxt and nxt not in "\r\n":
                i += 2
                if _is_anchor_at(text, i, anchors, query_field, memo):
                    return i
                if _is_reserved_anchor_shape_at(text, i):
                    fail_closed_anchor_start = True
                continue
            return i
        elif ch.isspace():
            if uri_query:
                nxt_pos = _skip_python_non_eol_space(text, i + 1)
                if not fail_closed_anchor_start and (
                    policy == "none"
                    or (
                        not _tail_guard_rejects(
                            text, nxt_pos, bare_kind, anchors, policy, memo
                        )
                        and not _prose_tail_has_guarded_separator(
                            text,
                            nxt_pos,
                            bare_kind,
                            anchors,
                            _tail_suffix_mode(policy),
                            memo,
                        )
                    )
                ):
                    return i
                if not fail_closed_anchor_start:
                    fail_closed_anchor_start = True
                if _is_anchor_at(text, nxt_pos, anchors, query_field, memo):
                    return i
                if _is_reserved_anchor_shape_at(text, nxt_pos):
                    fail_closed_anchor_start = True
                i = nxt_pos
                continue
            nxt_pos = _skip_python_non_eol_space(text, i + 1)
            if _is_anchor_at(text, nxt_pos, anchors, query_field, memo):
                return i
            if _is_reserved_anchor_shape_at(text, nxt_pos):
                fail_closed_anchor_start = True
            i = nxt_pos
            continue
        elif ord(ch) < 0x80 and ch not in _HEADER_LEFT_BLOCKED:
            if ch == ":":
                name_start = i
                while name_start > start and (
                    text[name_start - 1] in _STRICT_FIELD_NAME
                ):
                    name_start -= 1
                if (
                    name_start < i
                    and _is_reserved_anchor_shape_at(text, name_start)
                    and not _is_anchor_at(
                        text, name_start, anchors, query_field, memo
                    )
                ):
                    fail_closed_anchor_start = True
            if ch == ":" and i >= watermark.until:
                landing_kind, _ = _classify_landing_tail(
                    text,
                    i,
                    bare_kind,
                    anchors,
                    policy,
                    _tail_suffix_mode(policy),
                    memo,
                )
                if landing_kind == "reject":
                    fail_closed_anchor_start = True
                    i += 1
                    continue
                after_colon = _skip_auth_whitespace(text, i + 1)
                quoted_pair = (
                    i > 0
                    and text[i - 1] in "\"'"
                    and text[after_colon : after_colon + 1] in ("\"", "'")
                )
                if not quoted_pair:
                    next_pos, watermark.until = _strict_frame_tail_consume(
                        _strict_frame_tail_scan_start(
                            text, i, query_field, anchors, memo, None
                        ),
                        i,
                        watermark.until,
                    )
                    if next_pos is not None:
                        i = next_pos
                        continue
            if _is_anchor_at(text, i + 1, anchors, query_field, memo):
                return i
            if _is_reserved_anchor_shape_at(text, i + 1):
                fail_closed_anchor_start = True
        elif ord(ch) >= 0x80:
            nxt_pos = i + 1
            if _is_anchor_at(text, nxt_pos, anchors, query_field, memo):
                if memo.anchor_probe_stop:
                    i = nxt_pos
                return i
            if _is_reserved_anchor_shape_at(text, nxt_pos):
                fail_closed_anchor_start = True
        i += 1
    return n


def _comma_ows_list_continuation(
    text: str,
    comma_pos: int,
    comma_mode: str,
    anchors: _PreservedAnchors,
    query_field: bool,
    full_sibling_tail: bool,
    memo: _AnchorScanMemo,
    initial_frame_start: int | None,
    wrapper: _QuoteFrame | None,
    *,
    policy: str = "none",
) -> int | None:
    """The first character of the list element after the comma at `comma_pos`
    when that comma continues the value under `comma_mode`."""
    n = len(text)
    nxt = _skip_hspace(text, comma_pos + 1)
    initial_ctx = (
        None
        if initial_frame_start is None
        else _StrictFrameContext(
            frame_start=initial_frame_start,
            role=_ROLE_INITIAL,
            comma_blocks_eq=(
                comma_mode == _STRICT_COMMA_UNKNOWN_SCHEME_OWS_LIST
            ),
        )
    )
    if nxt < n and text[nxt] == "&":
        if initial_ctx is not None:
            tail = _strict_frame_tail_scan_start(
                text, comma_pos, query_field, anchors, memo, initial_ctx
            )
            if tail[0] == "clean_start":
                landed: int | None = tail[1]
            elif tail[0] == "clean_after_quote":
                landed = tail[2]
            else:
                landed = None
        else:
            landed = _clean_auth_record_tail_end(
                text, comma_pos, query_field, anchors, memo
            )
        clean_record_tail = landed is not None and not _tail_guard_rejects(
            text,
            landed,
            _bare_kind_from_query_field(query_field),
            anchors,
            policy,
            memo,
        )
    else:
        clean_record_tail = _is_strict_record_tail(text, nxt)
    if clean_record_tail or _is_anchor_at(text, nxt, anchors, query_field, memo):
        return None
    if (
        initial_ctx is not None
        and nxt < n
        and text[nxt] == "&"
    ):
        return _strict_frame_tail_continuation(
            _strict_frame_tail_scan_start(
                text, comma_pos, query_field, anchors, memo, initial_ctx
            )
        )
    if nxt == comma_pos + 1:
        quote_frame = _auth_param_quote_frame(text, nxt)
        if quote_frame is not None:
            qframe, open_len = quote_frame
            if _is_quoted_key_member_sibling(
                text,
                nxt,
                query_field,
                True,
                full_sibling_tail,
                wrapper,
                memo.quote_closer,
            ) or _is_comma_list_outer_quote_closer(
                text, nxt + open_len, qframe, wrapper, True, query_field, anchors, memo
            ):
                return None
            if (
                comma_mode == _STRICT_COMMA_UNKNOWN_SCHEME_OWS_LIST
                and initial_ctx is not None
            ):
                return _strict_frame_tail_continuation(
                    _strict_frame_tail_scan_start(
                        text, comma_pos, query_field, anchors, memo, initial_ctx
                    )
                )
            return nxt
        complete_sibling = (
            _is_following_json_sibling(
                text, nxt, query_field, True, memo.quote_closer, True
            )
            if full_sibling_tail
            else _is_strict_json_sibling_prefix(
                text, nxt, query_field, True, memo.quote_closer
            )
        )
        if complete_sibling:
            return None
        return nxt
    if nxt >= n:
        return None
    quote_frame = _auth_param_quote_frame(text, nxt)
    if quote_frame is not None:
        qframe, open_len = quote_frame
        if _is_quoted_key_member_sibling(
            text,
            nxt,
            query_field,
            False,
            full_sibling_tail,
            wrapper,
            memo.quote_closer,
        ) or _is_comma_list_outer_quote_closer(
            text, nxt + open_len, qframe, wrapper, True, query_field, anchors, memo
        ):
            return None
        if comma_mode == _STRICT_COMMA_UNKNOWN_SCHEME_OWS_LIST and initial_ctx is not None:
            return _strict_frame_tail_continuation(
                _strict_frame_tail_scan_start(
                    text, comma_pos, query_field, anchors, memo, initial_ctx
                )
            )
        return nxt
    ch = text[nxt]
    if ch in ";)]}>":
        if initial_ctx is not None:
            return _strict_frame_tail_continuation(
                _strict_frame_tail_scan_start(
                    text, comma_pos, query_field, anchors, memo, initial_ctx
                )
            )
        if _is_clean_auth_record_tail(text, comma_pos, query_field, anchors, memo):
            return None
        return _strict_frame_tail_continuation(
            _strict_frame_tail_scan_start(
                text, comma_pos, query_field, anchors, memo, None
            )
        )
    if ch == "\\":
        escaped = text[nxt + 1] if nxt + 1 < n else ""
        if not escaped or escaped in "nr\r\n":
            return None
        if escaped == "t" and _is_anchor_at(
            text, nxt + 2, anchors, query_field, memo
        ):
            return None
        return nxt
    if ord(ch) < 0x80 and ch not in _HEADER_LEFT_BLOCKED and ch != ",":
        if _is_anchor_at(text, nxt + 1, anchors, query_field, memo):
            return None
    if comma_mode in (
        _STRICT_COMMA_OWS_LIST,
        _STRICT_COMMA_LEGACY_OWS_LIST,
    ) and _is_non_anchor_logfmt_field_at(text, nxt):
        if full_sibling_tail:
            return nxt
        return None
    return nxt


def _is_strict_nonempty_eq_field_at(text: str, pos: int) -> bool:
    """Whether `pos` opens a nonempty logfmt `name=value` field, rather than an
    empty or `=`/`==`-padding-shaped token that only looks like one. A glued
    field needs an attached value (`foo=`, `YWJjZGVm=`, and `k2==` are
    credential material and not boundaries), while a spaced field
    (`status = 200`) skips the horizontal whitespace after `=` and still needs a
    nonempty value."""
    parsed = _strict_field_name_and_after(text, pos)
    if parsed is None:
        return False
    name, after = parsed
    if after >= len(text) or text[after] != "=":
        return False
    val_start = _skip_hspace(text, after + 1) if after > pos + len(name) else after + 1
    if val_start >= len(text):
        return False
    first = text[val_start]
    if first == "\\":
        escaped = text[val_start + 1] if val_start + 1 < len(text) else ""
        return bool(escaped) and escaped not in "nr\r\n"
    return not first.isspace() and first not in "=,;&)]}>"


def _is_strict_value_boundary(text: str, at: int) -> bool:
    """Whether `at` closes a preserved value (`***` or a correlation token):
    end of text, Python whitespace, `&`, or a structural closer."""
    if at >= len(text):
        return True
    ch = text[at]
    return ch.isspace() or ch in _STRICT_VALUE_BOUNDARY


def _is_strict_record_tail(text: str, at: int) -> bool:
    """Whether a `,`/`;` at `at` is trailing record punctuation rather than
    value content: it must be followed by end of text, Python whitespace, or
    `&`."""
    if at >= len(text):
        return True
    ch = text[at]
    return ch.isspace() or ch in _STRICT_RECORD_TAIL


def _strict_record_ends_at(text: str, pos: int) -> bool:
    """True when only horizontal whitespace or a record terminator follows."""
    nxt = _skip_hspace(text, pos)
    return nxt >= len(text) or text[nxt] in "\r\n"


def _strict_field_name_and_after(text: str, name_start: int) -> tuple[str, int] | None:
    n = len(text)
    if name_start >= n or not _is_ascii_alnum(text[name_start]):
        return None
    j = name_start + 1
    while j < n and text[j] in _STRICT_FIELD_NAME:
        j += 1
    return text[name_start:j], _skip_hspace(text, j)


def _is_glued_eq_padding_before_hspace(text: str, pos: int) -> bool:
    """Whether `pos` opens a `name=` token whose glued `=` is `token68`
    padding followed by spaced log prose rather than a field separator.

    The `=` must sit directly after the name, then SP or HTAB, then a
    non-horizontal-whitespace character that is neither a `,` nor an opening
    quote frame. This is the shape a padded credential takes when it runs into
    the next log field (`YWJjZGVm== value`), which must fail closed instead of
    being read as a `#auth-param` or a following field. A genuine glued field
    (`status=200`), a spaced field (`status = 200`), and a padding run with
    nothing after it are not padding."""
    parsed = _strict_field_name_and_after(text, pos)
    if parsed is None:
        return False
    name, after = parsed
    if after != pos + len(name) or text[after : after + 1] != "=":
        return False
    if text[after + 1 : after + 2] not in (" ", "\t"):
        return False
    value_start = _skip_hspace(text, after + 1)
    if value_start >= len(text):
        return False
    first = text[value_start]
    if first in ",\"'":
        return False
    if first == "\\":
        return text[value_start + 1 : value_start + 2] not in ("\"", "'")
    return not first.isspace()


def _is_pem_private_key_header_at(text: str, pos: int) -> bool:
    head = "-----BEGIN "
    return (
        text.startswith(head, pos)
        and _secret_pem_label_at(text, pos + len(head)) is not None
    )


def _cookie_outer_wrapper_frame(
    text: str, name_start: int
) -> tuple[bool, str] | None:
    """The quote that wraps a whole cookie header before its name, unless the
    name already carries its own key quote."""
    frame = _quote_frame_before(text, name_start, 0)
    if frame is None:
        return None
    (is_escaped, quote), length = frame
    open_start = name_start - length
    if open_start != 0 and text[open_start - 1] in _ASCII_WORD_CHARS:
        return None
    return (is_escaped, quote)


def _cookie_value_frame_after_colon(
    text: str,
    after_colon: int,
    wrapper: tuple[bool, str] | None,
) -> tuple[str, str, int]:
    """Resolve the cookie value frame after `colon` as `(frame_kind,
    frame_quote, value_start)`, shared by masking, anchor classification, and
    partial-anchor delegation."""
    value_quote = _quote_frame_at(text, after_colon)
    if value_quote is not None:
        (is_escaped, quote), quote_len = value_quote
        if (
            is_escaped
            and wrapper is not None
            and not wrapper[0]
            and wrapper[1] == quote
        ):
            return ("wrapper", quote, after_colon)
        return (
            "escaped" if is_escaped else "quoted",
            quote,
            after_colon + quote_len,
        )
    if wrapper is not None:
        is_escaped, quote = wrapper
        return ("escaped" if is_escaped else "wrapper", quote, after_colon)
    return ("bare", "", after_colon)


def _cookie_wrapper_inner_quote_len(
    text: str, at: int, wrapper_quote: str
) -> int:
    """The byte length of an escaped or double-escaped inner opener matching
    a plain wrapper quote immediately at `at` (`\"` is 2, `\\"` is 3), or 0."""
    if text[at : at + 1] != "\\":
        return 0
    if text[at + 1 : at + 2] == wrapper_quote:
        return 2
    if text[at + 1 : at + 2] == "\\" and text[at + 2 : at + 3] == wrapper_quote:
        return 3
    return 0


def _is_cookie_header_value_start_valid(
    text: str, name_start: int, colon: int
) -> bool:
    n = len(text)
    after_colon = _skip_hspace(text, colon + 1)
    wrapper = _cookie_outer_wrapper_frame(text, name_start)
    frame_kind, frame_quote, value_start = _cookie_value_frame_after_colon(
        text, after_colon, wrapper
    )
    guard_start = value_start
    if frame_kind == "wrapper":
        guard_start += _cookie_wrapper_inner_quote_len(text, value_start, frame_quote)
    eq = guard_start
    while eq < n and text[eq] in _COOKIE_NAME_CHARS:
        eq += 1
    if eq > guard_start and eq < n and text[eq] == "=":
        return True
    if text.startswith("***", guard_start):
        end = guard_start + 3
        if frame_kind == "quoted":
            return end < n and text[end] == frame_quote
        if frame_kind == "escaped":
            return (
                end + 1 < n
                and text[end] == "\\"
                and text[end + 1] == frame_quote
            )
        if end >= n or text[end] in "\r\n":
            return True
        if text[end] == "\\" and end + 1 < n and text[end + 1] in ("n", "r", '"', "'"):
            return True
        if text[end] in "\"'" and _is_strict_value_boundary(text, end + 1):
            return True
    return False


def _is_oauth_value_char(c: str) -> bool:
    return not (c.isspace() or c in ",;&\"'\\")


def _escaped_quote_is_closing(text: str, after: int) -> bool:
    if after >= len(text):
        return True
    c = text[after]
    return c.isspace() or c in ",;&\"'"


class _AnchorCandidate(NamedTuple):
    family: str
    start: int
    delimiter: int | None


def _classify_anchor_at(text: str, pos: int) -> _AnchorCandidate | None:
    """Recognize any reserved anchor at `pos` regardless of active owners or
    tail completeness. Bounded by `_MAX_STRICT_ANCHOR_LEN`."""
    n = len(text)
    if pos >= n:
        return None
    if _is_pem_private_key_header_at(text, pos):
        return _AnchorCandidate("pem", pos, None)
    if not _is_ascii_alnum(text[pos]):
        return None
    cap = min(pos + _MAX_STRICT_ANCHOR_LEN + 1, n)
    j = pos + 1
    while j < cap and text[j] in _STRICT_FIELD_NAME:
        j += 1
    if j - pos > _MAX_STRICT_ANCHOR_LEN:
        return None
    name = _ascii_lower(text[pos:j])
    after = _skip_hspace(text, j)
    if after >= n:
        return None
    delimiter = text[after]
    if delimiter == ":":
        if name in _AUTH_HEADER_ANCHORS:
            family = "auth_strict"
        elif name in _API_KEY_ANCHORS:
            family = "api_key"
        elif name in _STRICT_COOKIE_HEADER_NAMES and _is_cookie_header_value_start_valid(
            text, pos, after
        ):
            family = "cookie"
        elif name in _STRICT_OAUTH_KEY_NAMES:
            family = "oauth"
        else:
            return None
    elif delimiter == "=":
        if name in _AUTH_HEADER_ANCHORS:
            family = "auth_strict"
        elif name in _API_KEY_ANCHORS:
            family = "api_key"
        elif name in _STRICT_OAUTH_KEY_NAMES:
            family = "oauth"
        else:
            return None
    else:
        return None
    return _AnchorCandidate(family, pos, after)


def _is_reserved_anchor_shape_at(text: str, pos: int) -> bool:
    return _classify_anchor_at(text, pos) is not None or _is_legacy_auth_header_anchor_at(
        text, pos
    )


def _non_anchor_logfmt_unquoted_value_end(text: str, pos: int) -> int | None:
    """End one unquoted non-anchor logfmt value before its tail delimiter."""
    if not _is_non_anchor_logfmt_field_at(text, pos):
        return None
    name_end = pos
    while name_end < len(text) and text[name_end] in _STRICT_FIELD_NAME:
        name_end += 1
    after_name = _skip_hspace(text, name_end)
    value_start = (
        _skip_hspace(text, after_name + 1)
        if after_name > name_end
        else after_name + 1
    )
    end = value_start
    while end < len(text) and not (
        text[end].isspace() or text[end] in ',;&)]}>"\'\\'
    ):
        end += 1
    return end


def _handoff_outer_quote_transition(
    text: str,
    after_quote: int,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> tuple[str, int | None]:
    """Classify an outer quote without recursively delegating the next anchor."""
    if _classify_anchor_at(text, after_quote) is not None:
        return ("continue", after_quote)
    if after_quote < len(text):
        ch = text[after_quote]
        separator = (
            not (_is_ascii_alnum(ch) or ch == "_") and ch not in "-'\"\\"
            if ord(ch) < 0x80
            else True
        )
        if (
            separator
            and _classify_anchor_at(text, after_quote + 1) is not None
            and (ch != "&" or not query_field)
        ):
            return ("continue", after_quote + 1)
    if after_quote < len(text) and text[after_quote] in ",;":
        nxt = _skip_hspace(text, after_quote + 1)
        if _is_non_anchor_logfmt_field_at(text, nxt):
            return ("continue", nxt)
        return _handoff_punctuation_tail(
            text, after_quote, query_field, memo
        )
    if (
        after_quote < len(text)
        and (
            text[after_quote].isspace()
            or _is_non_anchor_logfmt_field_at(text, after_quote)
            or text[after_quote] in ")]}>&"
        )
    ):
        return ("continue", after_quote)
    if _is_strict_outer_quote_closer(
        text, after_quote, query_field, memo, _ANCHORS_NONE
    ):
        return ("accept", None)
    return ("reject", None)


def _handoff_tail_transition(
    text: str,
    after: int,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> tuple[str, int | None]:
    """Validate the complete tail after a partial owner's accepted value."""
    while True:
        if _classify_anchor_at(text, after) is not None:
            return ("continue", after)
        # A valid field prefix is not a safe tail by itself. Consume each
        # unquoted field, then classify what actually follows it; following
        # anchors still join the iterative owner chain without recursion.
        if _is_non_anchor_logfmt_field_at(text, after):
            end = _non_anchor_logfmt_unquoted_value_end(text, after)
            if end is None:
                return ("reject", None)
            after = end
        decision, next_pos = _handoff_tail_transition_structural(
            text, after, query_field, memo
        )
        if decision == "continue" and next_pos is not None:
            after = next_pos
            continue
        return (decision, next_pos)


def _handoff_tail_transition_structural(
    text: str,
    after: int,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> tuple[str, int | None]:
    """Classify one structural boundary in a handoff tail."""
    n = len(text)
    if after >= n:
        return ("accept", None)
    ch = text[after]
    if ch in "\r\n":
        return ("accept", None)
    if ch in ")]}>":
        k = after
        while k < n and text[k] in ')]}>':
            k += 1
        nxt = _skip_hspace(text, k)
        if nxt >= n or text[nxt] in "\r\n":
            return ("accept", None)
        if text[nxt] in "\"'":
            return _handoff_outer_quote_transition(text, nxt + 1, query_field, memo)
        if text[nxt] == ",":
            n2 = _skip_hspace(text, nxt + 1)
            if _is_complete_following_quoted_key(
                text, n2, query_field, memo.quote_closer
            ):
                return ("accept", None)
            if _is_non_anchor_logfmt_field_at(text, n2):
                return ("continue", n2)
            if _classify_anchor_at(text, n2) is not None:
                return ("continue", n2)
            if (
                n2 < n
                and ord(text[n2]) < 0x80
                and text[n2] not in _HEADER_LEFT_BLOCKED
                and text[n2] not in "-\"'\\"
                and _classify_anchor_at(text, n2 + 1) is not None
            ):
                return ("continue", n2 + 1)
            return ("reject", None)
        if _is_non_anchor_logfmt_field_at(text, nxt):
            return ("continue", nxt)
        if _classify_anchor_at(text, nxt) is not None:
            return ("continue", nxt)
        if _is_strict_record_tail(text, nxt):
            return ("accept", None)
        return ("reject", None)
    if ch in "\"'":
        return _handoff_outer_quote_transition(text, after + 1, query_field, memo)
    if ch == "\\":
        nxt = text[after + 1] if after + 1 < n else ""
        if nxt == "" or nxt in "\r\nnr":
            return ("accept", None)
        if nxt in "\"'":
            return _handoff_outer_quote_transition(text, after + 2, query_field, memo)
        if nxt == "t":
            return (
                ("continue", after + 2)
                if _classify_anchor_at(text, after + 2) is not None
                else ("reject", None)
            )
        return ("reject", None)
    if ch == "&":
        if query_field:
            return ("accept", None)
        if _is_strict_record_tail(text, after + 1):
            return ("accept", None)
        if _is_non_anchor_logfmt_field_at(text, after + 1):
            return ("continue", after + 1)
        return (
            ("continue", after + 1)
            if _classify_anchor_at(text, after + 1) is not None
            else ("reject", None)
        )
    if ch in ",;":
        return _handoff_punctuation_tail(text, after, query_field, memo)
    if ch in " \t":
        nxt = _skip_hspace(text, after)
        if nxt >= n or text[nxt] in "\r\n":
            return ("accept", None)
        if _is_non_anchor_logfmt_field_at(text, nxt):
            return ("continue", nxt)
        return ("continue", nxt)
    if ch.isspace():
        nxt = _skip_python_non_eol_space(text, after)
        if nxt >= n or text[nxt] in "\r\n":
            return ("accept", None)
        return ("continue", nxt)
    if ord(ch) < 0x80 and ch not in _HEADER_LEFT_BLOCKED and ch != "-":
        return (
            ("continue", after + 1)
            if _classify_anchor_at(text, after + 1) is not None
            else ("reject", None)
        )
    return ("reject", None)


def _valid_plain_wrapper_opener(text: str, quote_pos: int) -> bool:
    if quote_pos == 0:
        return True
    prev = text[quote_pos - 1]
    if prev.isascii() and (prev.isalnum() or prev == "_"):
        previous = text[quote_pos - 2] if quote_pos > 1 else ""
        return prev in "rR" and not (
            previous.isascii() and (previous.isalnum() or previous == "_")
        )
    return True


def _enclosing_wrapper_at(
    text: str, at: int, memo: _AnchorScanMemo
) -> tuple[_QuoteFrame, int, int, int, int] | None:
    """The innermost validated enclosing wrapper at `at`:
    `(wrapper, opener_quote, arity, closer_start, closer_end)`."""
    plain = None
    frame = _cookie_enclosing_quote_frame_before(text, at)
    if frame is not None:
        quote, opener = frame
        if _valid_plain_wrapper_opener(text, opener):
            end = _wrapper_json_string_end_with_stride(
                text, opener, quote, 0, 1
            )
            if end is not None:
                closer_start = end - 1
                if opener < at <= closer_start:
                    plain = ((False, quote), opener, 0, closer_start, end)
    encoded = None
    eframe = _cookie_enclosing_encoded_frame_record(text, at, memo)
    if eframe is not None:
        quote, arity, closer_start, run_start = eframe
        opener_quote = run_start + arity
        valid_opener = (
            run_start == 0
            or not (
                text[run_start - 1].isascii()
                and (text[run_start - 1].isalnum() or text[run_start - 1] == "_")
            )
            or text[run_start - 1] in "rR"
        )
        if valid_opener and opener_quote < at <= closer_start:
            encoded = (
                (True, quote),
                opener_quote,
                arity,
                closer_start,
                closer_start + arity + 1,
            )
    if plain is not None and encoded is not None:
        return encoded if encoded[1] > plain[1] else plain
    return plain if plain is not None else encoded


def _auth_value_frame_at(
    text: str,
    name_start: int,
    delimiter: int,
    key_had_closing_quote: bool,
    memo: _AnchorScanMemo | None = None,
) -> tuple[tuple[str, str], int, int, bool, bool, _QuoteFrame | None]:
    """The auth header value frame after `delimiter`:
    `(frame, value_start, raw_value_start, key_had_closing_quote,
    empty_wrapper_closer, enclosing_wrapper)`, mirroring the Rust
    `auth_value_frame_at`."""
    if memo is None:
        memo = _AnchorScanMemo()
    bare_kind = _bare_frame_kind_at(text, name_start, delimiter, key_had_closing_quote)
    after = (
        _skip_uri_query_leading_space(text, delimiter + 1)
        if bare_kind == _BARE_KIND_URI_QUERY
        else _skip_hspace(text, delimiter + 1)
    )
    adjacent_wrapper = _wrapper_quote_frame(
        text, name_start, key_had_closing_quote
    )
    raw_wrapper = (
        _raw_string_wrapper_quote_frame(text, name_start, key_had_closing_quote)
        if adjacent_wrapper is None
        else None
    )
    wrapper = adjacent_wrapper
    serialized_info = None
    if (
        wrapper is None
        and raw_wrapper is None
        and not key_had_closing_quote
    ):
        serialized_info = _enclosing_wrapper_at(text, name_start, memo)
    if serialized_info is not None:
        (escaped, quote), opener_quote, arity, closer_start, closer_end = serialized_info
        if closer_start <= after < closer_end:
            frame = ("escaped_quoted" if escaped else "wrapper_quoted", quote)
            return frame, after, after, key_had_closing_quote, True, None
    serialized = None
    if serialized_info is not None and text[after : after + 1] in ("\"", "'", "\\"):
        memo.serialized_wrapper_arities[name_start] = serialized_info[2]
        serialized = serialized_info
    enclosing_wrapper = (
        wrapper
        if wrapper is not None
        else (
            raw_wrapper
            if raw_wrapper is not None
            else (serialized[0] if serialized is not None else None)
        )
    )
    qf = _quote_frame_at(text, after)
    if qf is not None:
        (escaped, quote), length = qf
        if wrapper == (escaped, quote):
            frame = ("escaped_quoted" if escaped else "wrapper_quoted", quote)
            return frame, after, after, key_had_closing_quote, True, None
        if escaped:
            return (
                ("escaped_quoted", quote),
                after + length,
                after,
                key_had_closing_quote,
                False,
                enclosing_wrapper,
            )
        return (
            ("quoted", quote),
            after + length,
            after,
            key_had_closing_quote,
            False,
            enclosing_wrapper,
        )
    if wrapper is not None:
        escaped, quote = wrapper
        return (
            ("escaped_quoted" if escaped else "wrapper_quoted", quote),
            after,
            after,
            key_had_closing_quote,
            False,
            wrapper,
        )
    return (
        ("bare", text[delimiter]),
        after,
        after,
        key_had_closing_quote,
        False,
        enclosing_wrapper,
    )


def _evaluate_partial_anchor(
    text: str,
    candidate: _AnchorCandidate,
    anchors: _PreservedAnchors,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> tuple[str, bool, int, tuple[str, int, int, int] | None, int | None]:
    """Evaluate one partial-owner candidate. Returns
    `(kind, delegable, owned_end, hop, next_pos)` where `kind` is `verdict` or
    `continue` and `hop` is `(slot_kind, slot, raw_end, final_end)`."""
    n = len(text)
    delim = candidate.delimiter
    if delim is None:
        return ("verdict", False, candidate.start, None, None)
    if candidate.family == "cookie":
        if not anchors.cookie:
            return ("verdict", False, delim, None, None)
        after = _skip_hspace(text, delim + 1)
        wrapper = _cookie_outer_wrapper_frame(text, candidate.start)
        frame_kind, quote, value_start = _cookie_value_frame_after_colon(
            text, after, wrapper
        )
        escaped = frame_kind == "escaped"
        guard_start = value_start
        if frame_kind == "wrapper":
            guard_start += _cookie_wrapper_inner_quote_len(
                text, value_start, quote
            )
        eq = guard_start
        while eq < n and text[eq] in _COOKIE_NAME_CHARS:
            eq += 1
        if eq > guard_start and eq < n and text[eq] == "=":
            scan_start = eq + 1
        elif text.startswith("***", guard_start):
            scan_start = guard_start + 3
        else:
            scan_start = guard_start
        val_end = _cookie_value_end(text, scan_start, frame_kind, quote, memo)
        if frame_kind == "bare":
            # A bare frame can end at a quote inside its cookie pair. Prove
            # the suffix instead of assuming total ownership.
            final_end = val_end
        elif escaped:
            if text[val_end : val_end + 2] == "\\" + quote:
                final_end = val_end + 2
            elif val_end >= n or text[val_end] in "\r\n":
                final_end = val_end
            else:
                final_end = None
        else:
            if val_end < n and text[val_end] == quote:
                final_end = val_end + 1
            elif val_end >= n or text[val_end] in "\r\n":
                final_end = val_end
            else:
                final_end = None
        if final_end is None:
            return (
                "verdict",
                False,
                val_end,
                ("cookie", 0, val_end, val_end),
                None,
            )
        hop = ("cookie", 0, val_end, final_end)
        decision, next_pos = _handoff_tail_transition(
            text, final_end, query_field, memo
        )
        if decision == "accept":
            return ("verdict", True, final_end, hop, None)
        if decision == "reject":
            return ("verdict", False, final_end, hop, None)
        return ("continue", False, final_end, hop, next_pos)
    if candidate.family == "oauth":
        if not anchors.oauth:
            return ("verdict", False, delim, None, None)
        frame, val_start = _oauth_value_frame_after(text, delim)
        before_name = candidate.start
        while before_name > 0 and text[before_name - 1] in " \t":
            before_name -= 1
        frame_enclosed = False
        if frame[0] == "double_escaped_quoted":
            value_frame_before = _quote_frame_before(text, val_start, 0)
            name_frame_before = _quote_frame_before(text, before_name, 0)
            frame_enclosed = (
                value_frame_before is not None
                and not value_frame_before[0][0]
                and value_frame_before[0][1] == frame[1]
            ) or (
                name_frame_before is not None
                and not name_frame_before[0][0]
                and name_frame_before[0][1] == frame[1]
            )
        elif frame[0] == "escaped_quoted":
            name_frame_before = _quote_frame_before(text, before_name, 0)
            frame_enclosed = (
                name_frame_before is not None
                and name_frame_before[0][0]
                and name_frame_before[0][1] == frame[1]
            )
        span = _oauth_value_span(
            text,
            val_start,
            frame,
            query_field,
            frame_enclosed,
            "handoff",
            memo,
        )
        if span is None:
            return ("verdict", False, val_start, None, None)
        val_end, escaped_candidate_closed = span[1], span[2]
        if escaped_candidate_closed:
            return ("verdict", False, val_end, ("oauth", 0, val_end, val_end), None)
        kind, quote = frame
        if kind == "unquoted":
            final_end = val_end
        elif kind == "quoted":
            if val_end < n and text[val_end] == quote:
                final_end = val_end + 1
            elif val_end >= n or text[val_end] in "\r\n":
                final_end = val_end
            else:
                return (
                    "verdict",
                    False,
                    val_end,
                    ("oauth", 0, val_end, val_end),
                    None,
                )
        elif kind == "escaped_quoted":
            if text[val_end : val_end + 2] == "\\" + quote:
                final_end = val_end + 2
            elif val_end >= n or text[val_end] in "\r\n":
                final_end = val_end
            else:
                return (
                    "verdict",
                    False,
                    val_end,
                    ("oauth", 0, val_end, val_end),
                    None,
                )
        else:
            final_end = val_end
        hop = ("oauth", 0, val_end, final_end)
        decision, next_pos = _handoff_tail_transition(
            text, final_end, query_field, memo
        )
        if decision == "accept":
            return ("verdict", True, final_end, hop, None)
        if decision == "reject":
            return ("verdict", False, final_end, hop, None)
        return ("continue", False, final_end, hop, next_pos)
    # auth_strict / api_key
    is_api_key = candidate.family == "api_key"
    owned = anchors.api_key if is_api_key else anchors.auth_strict
    if not owned:
        return ("verdict", False, delim, None, None)
    inner_bare_kind = _bare_frame_kind_at(
        text, candidate.start, delim, False
    )
    (
        frame,
        val_start,
        raw_value_start,
        key_had_closing_quote,
        empty_wrapper_closer,
        enclosing_wrapper,
    ) = _auth_value_frame_at(text, candidate.start, delim, False, memo)
    reclassified_wrapper: _QuoteFrame | None = None
    if empty_wrapper_closer:
        probe_memo = _AnchorScanMemo()
        probe_memo.quote_closer = memo.quote_closer
        probe_memo.anchor_probe_stop = True
        frame, val_start, empty_wrapper_closer, reclassified_wrapper = (
            _reclassify_glued_empty_wrapper_frame(
                text,
                val_start,
                candidate.start,
                frame,
                inner_bare_kind,
                _ANCHORS_NONE,
                probe_memo,
            )
        )
    if empty_wrapper_closer:
        return ("verdict", False, delim, None, None)
    scheme_cred_start = val_start
    if not is_api_key:
        separator = _known_scheme_separator(text, val_start)
        if separator is not None:
            scheme_cred_start = separator[1]
    cred_probe = (
        scheme_cred_start
        if not is_api_key and frame[0] == "bare"
        else val_start
    )
    if _classify_anchor_at(text, cred_probe) is not None:
        return (
            "continue",
            False,
            val_start,
            ("auth", 0, val_start, val_start),
            cred_probe,
        )
    if text.startswith("***", scheme_cred_start):
        final_end = _redacted_auth_value_final_end(
            text,
            scheme_cred_start,
            frame,
            reclassified_wrapper or enclosing_wrapper,
            anchors,
            inner_bare_kind,
            memo,
        )
        if final_end is not None:
            hop = ("auth", 0, final_end, final_end)
            decision, next_pos = _handoff_tail_transition(
                text, final_end, query_field, memo
            )
            if decision == "accept":
                return ("verdict", True, final_end, hop, None)
            if decision == "reject":
                return ("verdict", False, final_end, hop, None)
            return ("continue", False, final_end, hop, next_pos)
    kind, quote = frame
    empty_final_end: int | None = None
    if kind == "bare":
        if val_start >= n or text[val_start] in "\r\n":
            empty_final_end = val_start
    elif kind in ("quoted", "wrapper_quoted"):
        if val_start < n and text[val_start] == quote:
            empty_final_end = val_start + 1
    elif kind == "escaped_quoted":
        if text[val_start : val_start + 2] == "\\" + quote:
            empty_final_end = val_start + 2
    elif kind == "double_escaped_quoted":
        if text[val_start : val_start + 3] == "\\\\" + quote:
            empty_final_end = val_start + 3
    if empty_final_end is not None:
        decision, _next_pos = _handoff_tail_transition(
            text, empty_final_end, query_field, memo
        )
        return ("verdict", decision == "accept", empty_final_end, None, None)
    disabled = _ANCHORS_NONE
    previous_probe = memo.anchor_probe_stop
    memo.anchor_probe_stop = True
    memo.landing_quote_rejected = False
    try:
        span = (
            _strict_opaque_value(
                text,
                val_start,
                candidate.start,
                frame,
                inner_bare_kind,
                disabled,
                memo,
                reclassified_wrapper=reclassified_wrapper,
                enclosing_wrapper=enclosing_wrapper,
                raw_value_start=raw_value_start,
                key_had_closing_quote=key_had_closing_quote,
            )
            if is_api_key
            else _strict_auth_value(
                text,
                val_start,
                candidate.start,
                frame,
                inner_bare_kind,
                disabled,
                memo,
                reclassified_wrapper=reclassified_wrapper,
                enclosing_wrapper=enclosing_wrapper,
                raw_value_start=raw_value_start,
                key_had_closing_quote=key_had_closing_quote,
            )
        )
    finally:
        memo.anchor_probe_stop = previous_probe
    quote_rejected = memo.landing_quote_rejected
    memo.landing_quote_rejected = False
    if span is None:
        if (
            frame[0] == "bare"
            and scheme_cred_start < n
            and text[scheme_cred_start] in ")]}>"
        ):
            hop = ("auth", 0, scheme_cred_start + 1, scheme_cred_start + 1)
            decision, next_pos = _handoff_tail_transition(
                text, scheme_cred_start, query_field, memo
            )
            if decision == "accept":
                return ("verdict", True, scheme_cred_start + 1, hop, None)
            if decision == "reject":
                return ("verdict", False, scheme_cred_start + 1, None, None)
            return ("continue", False, scheme_cred_start + 1, hop, next_pos)
        return ("verdict", False, val_start, None, None)
    start, end = span
    if frame[0] == "bare" and frame[1] == "=":
        end = _auth_bare_query_value_end(text, start, end)
    if end <= start:
        return ("verdict", False, start, None, None)
    if quote_rejected:
        return ("verdict", False, end, None, None)
    kind, quote = frame
    final_end = end
    if kind in ("quoted", "wrapper_quoted"):
        if end < n and text[end] == quote:
            final_end = end + 1
    elif kind == "escaped_quoted":
        if text[end : end + 2] == "\\" + quote:
            final_end = end + 2
    elif kind == "double_escaped_quoted":
        if text[end : end + 3] == "\\\\" + quote:
            final_end = end + 3
    hop = ("auth", 0, end, final_end)
    decision, next_pos = _handoff_tail_transition(
        text, final_end, query_field, memo
    )
    if decision == "accept":
        return ("verdict", True, final_end, hop, None)
    if decision == "reject":
        return ("verdict", False, final_end, hop, None)
    return ("continue", False, final_end, hop, next_pos)


def _is_delegable_anchor_at(
    text: str,
    candidate: _AnchorCandidate,
    anchors: _PreservedAnchors,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> bool:
    """True only when `candidate` is owned by an active rule in `anchors` and
    its owning lane covers the complete credential suffix through a safe suffix
    or clean iterative multi-hop chain."""
    verdict = False
    while True:
        if candidate.family == "pem":
            verdict = True
            break
        kind, delegable, _step_owned_end, _hop, next_pos = _evaluate_partial_anchor(
            text, candidate, anchors, query_field, memo
        )
        if kind == "verdict":
            verdict = delegable
            break
        assert next_pos is not None
        next_candidate = _classify_anchor_at(text, next_pos)
        if next_candidate is None:
            verdict = False
            break
        candidate = next_candidate
    return verdict


def _auth_anchor_has_nonempty_span(
    text: str,
    candidate: _AnchorCandidate,
    is_api_key: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether an auth/api-key anchor owns a non-empty credential span,
    ignoring trailing prose outside that credential."""
    delim = candidate.delimiter
    if delim is None:
        return False
    inner_bare_kind = _bare_frame_kind_at(
        text, candidate.start, delim, False
    )
    inner_query_field = _bare_query_field(inner_bare_kind)
    (
        frame,
        val_start,
        raw_value_start,
        key_had_closing_quote,
        empty_wrapper_closer,
        enclosing_wrapper,
    ) = _auth_value_frame_at(text, candidate.start, delim, False, memo)
    reclassified_wrapper: _QuoteFrame | None = None
    if empty_wrapper_closer:
        probe_memo = _AnchorScanMemo()
        probe_memo.quote_closer = memo.quote_closer
        probe_memo.anchor_probe_stop = True
        frame, val_start, empty_wrapper_closer, reclassified_wrapper = (
            _reclassify_glued_empty_wrapper_frame(
                text,
                val_start,
                candidate.start,
                frame,
                inner_bare_kind,
                _ANCHORS_NONE,
                probe_memo,
            )
        )
    if empty_wrapper_closer:
        return False
    disabled = _ANCHORS_NONE
    owner_memo = _AnchorScanMemo()
    owner_memo.quote_closer = memo.quote_closer
    owner_memo.anchor_probe_stop = True
    kind, quote = frame
    cred_start = val_start
    if not is_api_key and kind == "bare":
        separator = _known_scheme_separator(text, val_start)
        if separator is not None:
            cred_start = separator[1]
    if text.startswith("***", cred_start):
        after = cred_start + 3
        if kind == "bare":
            closed = (
                _strict_preserved_prefix_end(
                    text, cred_start, disabled, inner_query_field, owner_memo
                )
                is not None
            )
        elif kind in ("quoted", "wrapper_quoted"):
            closed = after < len(text) and text[after] == quote
        elif kind == "escaped_quoted":
            closed = text[after : after + 2] == "\\" + quote
        else:
            closed = text[after : after + 3] == "\\\\" + quote
        if closed:
            return True
    span = (
        _strict_opaque_value(
            text,
            val_start,
            candidate.start,
            frame,
            inner_bare_kind,
            disabled,
            owner_memo,
            reclassified_wrapper=reclassified_wrapper,
            enclosing_wrapper=enclosing_wrapper,
            raw_value_start=raw_value_start,
            key_had_closing_quote=key_had_closing_quote,
        )
        if is_api_key
        else _strict_auth_value(
            text,
            val_start,
            candidate.start,
            frame,
            inner_bare_kind,
            disabled,
            owner_memo,
            reclassified_wrapper=reclassified_wrapper,
            enclosing_wrapper=enclosing_wrapper,
            raw_value_start=raw_value_start,
            key_had_closing_quote=key_had_closing_quote,
        )
    )
    if span is None:
        return False
    start, end = span
    if frame[0] == "bare" and frame[1] == "=":
        end = _auth_bare_query_value_end(text, start, end)
    return end > start


def _is_following_header_anchor_boundary_at(
    text: str,
    pos: int,
    anchors: _PreservedAnchors,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether `pos` opens a following header anchor safe to stop before even
    when its trailing log prose is not a handoff-safe suffix."""
    if _is_anchor_at(text, pos, anchors, query_field, memo):
        return True
    candidate = _classify_anchor_at(text, pos)
    if candidate is None:
        return False
    if candidate.family == "auth_strict" and anchors.auth_strict:
        is_api_key = False
    elif candidate.family == "api_key" and anchors.api_key:
        is_api_key = True
    else:
        return False
    return _auth_anchor_has_nonempty_span(
        text, candidate, is_api_key, anchors, memo
    )


def _is_anchor_at(
    text: str,
    pos: int,
    anchors: _PreservedAnchors,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> bool:
    if memo.anchor_probe_stop:
        return _classify_anchor_at(text, pos) is not None
    candidate = _classify_anchor_at(text, pos)
    if candidate is not None:
        if _is_delegable_anchor_at(text, candidate, anchors, query_field, memo):
            return True
    return anchors.auth_legacy and _is_legacy_auth_header_anchor_at(text, pos)


def _is_strict_field_or_delegable_anchor_at(
    text: str,
    pos: int,
    anchors: _PreservedAnchors,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> bool:
    if memo.anchor_probe_stop and _classify_anchor_at(text, pos) is not None:
        return True
    candidate = _classify_anchor_at(text, pos)
    if candidate is not None:
        if _is_delegable_anchor_at(text, candidate, anchors, query_field, memo):
            return True
        if anchors.auth_legacy and _is_legacy_auth_header_anchor_at(text, pos):
            return True
        return False
    if anchors.auth_legacy and _is_legacy_auth_header_anchor_at(text, pos):
        return True
    return _is_strict_nonempty_eq_field_at(text, pos)


_LEGACY_AUTH_ANCHOR_FRAME_RE = re.compile(
    r"(?:(?P<word>authorization(?:\\?[\"'])?[ \t]*:[ \t]*(?:\\?[\"'])?)"
    r"|(?P<proxy>proxy_authorization(?:\\?[\"'])?[ \t]*:[ \t]*(?:\\?[\"'])?)"
    r"|(?P<named>(?P<named_name>"
    + "|".join(_AUTH_HEADER_NAMES)
    + r")(?P<named_key_quote>\\?[\"'])?[ \t]*="
    + r"(?P<named_ws>(?:[ \t]|\\[tnr])*)(?P<named_val_quote>\\?[\"'])?))"
    r"(?:Bearer|Token|Basic)[ \t]+(?P<first>[^\s,;\"'\\])",
    re.IGNORECASE,
)


def _legacy_redacted_value_boundary(text: str, end: int) -> bool:
    """Whether a redacted legacy value's `***` ends at a clean value boundary,
    including a closing quote followed by one, matching the Rust legacy
    redacted-anchor fallback."""
    return _is_strict_value_boundary(text, end) or (
        end < len(text)
        and text[end] in "\"'"
        and _is_strict_value_boundary(text, end + 1)
    )


def _legacy_redacted_auth_header_frame_at(
    text: str, pos: int, *, word_only: bool = False
) -> bool:
    """Whether `pos` opens a legacy auth-header frame carrying an already
    redacted `***` value, which the Rust legacy anchor recognizer owns."""
    m = _AUTH_HEADER_FRAME_RE.match(text, pos)
    if m is None:
        return False
    if m.group("framed") is not None:
        if not _auth_word_left_boundary_ok(text, pos):
            return False
        delimiter = ":"
    else:
        if word_only or not _header_left_boundary_ok(text, pos):
            return False
        delimiter = m.group("delimiter")
        if (
            delimiter == ":"
            and _ascii_lower(m.group("named_name")) != "proxy_authorization"
        ):
            return False
    value_quote = m.group("value_quote")
    raw = m.start("value_quote") if value_quote is not None else m.end()
    if (
        delimiter == "="
        and m.group("named_key_quote") is None
        and pos > 0
        and text[pos - 1] in "?&"
    ):
        raw = _skip_uri_query_leading_space(text, raw)
    frame_start = _skip_quote_frame(text, raw)
    return text.startswith("***", frame_start) and _legacy_redacted_value_boundary(
        text, frame_start + 3
    )


def _legacy_unknown_scheme_space_end(text: str, pos: int, limit: int) -> int | None:
    if pos >= limit:
        return None
    ch = text[pos]
    if ch in " \t":
        return pos + 1
    if ch == "\\":
        end = _literal_whitespace_escape_end(text, pos)
        if end is not None and end <= limit and text[end - 1] == "t":
            return end
    return None


def _legacy_unknown_scheme_skip_space(text: str, pos: int, limit: int) -> int:
    while True:
        nxt = _legacy_unknown_scheme_space_end(text, pos, limit)
        if nxt is None:
            return pos
        pos = nxt


def _legacy_unknown_scheme_quote_open(text: str, pos: int, limit: int) -> bool:
    return pos < limit and _auth_param_quote_frame(text, pos) is not None


def _legacy_unknown_scheme_auth_param_start(text: str, start: int, limit: int) -> bool:
    if start >= limit or not _is_ascii_alnum(text[start]):
        return False
    i = start + 1
    while i < limit and (_is_ascii_alnum(text[i]) or text[i] in "_.-"):
        i += 1
    i = _legacy_unknown_scheme_skip_space(text, i, limit)
    if i >= limit or text[i] != "=":
        return False
    i = _legacy_unknown_scheme_skip_space(text, i + 1, limit)
    if i >= limit:
        return False
    if _legacy_unknown_scheme_quote_open(text, i, limit):
        return True
    ch = text[i]
    is_stop = ch.isspace() or ch in ",=\"'\\])}>"
    if not is_stop and ch != ";":
        return True
    return ch not in "=;)]}>\r\n"


def _legacy_unknown_scheme_comma_list_proof(
    text: str, start: int, limit: int, stop_at_amp: bool
) -> bool:
    i = start
    while i < limit:
        ch = text[i]
        if ch in ",;\r\n" or (stop_at_amp and ch == "&"):
            break
        if _legacy_unknown_scheme_space_end(text, i, limit) is not None:
            break
        i += 1
    if i == start:
        return False
    i = _legacy_unknown_scheme_skip_space(text, i, limit)
    if i >= limit or text[i] != ",":
        return False
    i = _legacy_unknown_scheme_skip_space(text, i + 1, limit)
    return i < limit and text[i] not in "\r\n,"


def _legacy_unknown_scheme_single_token_proof(
    text: str, start: int, limit: int, stop_at_amp: bool
) -> bool:
    i = start
    while i < limit:
        ch = text[i]
        if ch in "\r\n,;" or (stop_at_amp and ch == "&"):
            break
        if _legacy_unknown_scheme_space_end(text, i, limit) is not None:
            break
        i += 1
    token = text[start:i]
    return bool(token) and (
        token.startswith("***")
        or _is_opaque_auth_credential(token)
        or len(token.encode("utf-8")) >= _OPAQUE_AUTH_MIN_BYTES
        or token.endswith("=")
    )


def _legacy_unknown_scheme_credential_proof(
    text: str,
    credential_start: int,
    limit: int,
    stop_at_amp: bool,
    *,
    allow_nested_known: bool = True,
) -> bool:
    if credential_start >= limit or text[credential_start] in "\r\n":
        return False
    if stop_at_amp and text[credential_start] == "&":
        return False
    if _is_pem_private_key_header_at(text, credential_start):
        return False
    if _legacy_unknown_scheme_quote_open(text, credential_start, limit):
        return True
    if allow_nested_known:
        scheme_end = _leading_known_scheme_end(text, credential_start)
        if scheme_end is not None and scheme_end < limit:
            nested_start = _skip_known_scheme_credential_start(text, scheme_end)
            if nested_start < limit and text[nested_start] not in "\r\n":
                if _legacy_unknown_scheme_credential_proof(
                    text,
                    nested_start,
                    limit,
                    stop_at_amp,
                    allow_nested_known=False,
                ):
                    return True
    if not _is_glued_eq_padding_before_hspace(
        text, credential_start
    ) and _legacy_unknown_scheme_auth_param_start(
        text, credential_start, limit
    ):
        return True
    if _legacy_unknown_scheme_comma_list_proof(
        text, credential_start, limit, stop_at_amp
    ):
        return True
    return _legacy_unknown_scheme_single_token_proof(
        text, credential_start, limit, stop_at_amp
    )


def _legacy_unknown_scheme_start(
    text: str, value_start: int, limit: int
) -> tuple[int, int] | None:
    if value_start >= limit:
        return None
    token_end = _correlation_token_end(text, value_start)
    if token_end is not None and token_end <= limit and _is_strict_value_boundary(
        text, token_end
    ):
        return None
    if _is_pem_private_key_header_at(
        text, value_start
    ) or _classify_anchor_at(text, value_start) is not None:
        return None
    scheme_end = value_start
    while scheme_end < limit:
        ch = text[scheme_end]
        if ch not in _AUTH_TCHAR or ch in "'&":
            break
        is_word = _is_ascii_alnum(ch) or ch == "_"
        if (
            not is_word
            and ch != "-"
            and scheme_end + 1 < limit
            and (
                _is_pem_private_key_header_at(text, scheme_end + 1)
                or _classify_anchor_at(text, scheme_end + 1) is not None
            )
        ):
            return None
        scheme_end += 1
    if scheme_end == value_start:
        return None
    if not (text[value_start].isascii() and text[value_start].isalpha()):
        return None
    sep_end = _legacy_unknown_scheme_space_end(text, scheme_end, limit)
    if sep_end is None:
        return None
    credential_start = _legacy_unknown_scheme_skip_space(text, sep_end, limit)
    return scheme_end, credential_start


def _legacy_unknown_scheme_frame_at(
    text: str, pos: int, *, word_only: bool = False
) -> bool:
    """Whether a legacy header frame at `pos` carries an eligible unknown
    HTTP scheme whose credential proof the owning legacy lane masks (mirroring
    the Rust anchor recognizer's unknown-scheme arm)."""
    m = _AUTH_HEADER_FRAME_RE.match(text, pos)
    if m is None:
        return False
    if m.group("framed") is not None:
        if not _auth_word_left_boundary_ok(text, pos):
            return False
        delimiter = ":"
        key_had_closing_quote = m.group("framed_key_quote") is not None
        delimiter_pos = text.index(":", pos, m.end())
    else:
        if word_only or not _header_left_boundary_ok(text, pos):
            return False
        delimiter = m.group("delimiter")
        if (
            delimiter == ":"
            and _ascii_lower(m.group("named_name")) != "proxy_authorization"
        ):
            return False
        key_had_closing_quote = m.group("named_key_quote") is not None
        delimiter_pos = m.start("delimiter")
    value_quote = m.group("value_quote")
    raw = m.start("value_quote") if value_quote is not None else m.end()
    if (
        delimiter == "="
        and m.group("named_key_quote") is None
        and pos > 0
        and text[pos - 1] in "?&"
    ):
        raw = _skip_uri_query_leading_space(text, raw)
    frame_start = _skip_quote_frame(text, raw)
    scheme = _LEGACY_AUTH_SCHEME_RE.match(text, frame_start)
    if (
        scheme is not None
        and scheme.end() < len(text)
        and text[scheme.end()] in " \t"
    ):
        # The known-scheme branch owns this frame shape (and rejects it when
        # the value's first byte is not legacy-valid); never reinterpret it
        # as an unknown scheme anchor.
        return False
    memo = _AnchorScanMemo()
    (
        frame,
        value_start,
        _raw_value_start,
        _key_q,
        _empty_wrapper_closer,
        _enclosing_wrapper,
    ) = _auth_value_frame_at(
        text, pos, delimiter_pos, key_had_closing_quote, memo
    )
    if frame[0] == "bare":
        limit = len(text)
    else:
        outcome, closer = _scan_auth_quote_closer(
            text,
            value_start,
            frame[0],
            frame[1],
            delimiter == "=",
            memo.quote_closer,
        )
        if frame[0] in ("quoted", "wrapper_quoted") or outcome in (
            "closed",
            "unclosed",
        ):
            limit = closer
        else:
            limit = len(text)
            for break_ch in ("\r", "\n"):
                index = text.find(break_ch, closer)
                if index != -1:
                    limit = min(limit, index)
    start = _legacy_unknown_scheme_start(text, frame_start, limit)
    if start is None:
        return False
    _scheme_end, credential_start = start
    if credential_start >= limit:
        return False
    value_is_quoted = value_quote is not None or (
        _wrapper_quote_frame(text, pos, key_had_closing_quote) is not None
    )
    if (
        delimiter == "="
        and not value_is_quoted
        and text[credential_start] == "&"
    ):
        return False
    stop_at_amp = delimiter == "=" and not value_is_quoted
    return _legacy_unknown_scheme_credential_proof(
        text, credential_start, limit, stop_at_amp
    )


def _legacy_auth_header_frame_at(
    text: str, pos: int, *, word_only: bool = False
) -> bool:
    """Whether `pos` opens one owner-valid frame the legacy `auth_headers`
    grammar owns: `Authorization:` behind its historical word-byte boundary,
    `proxy_authorization:` behind the shared header-name boundary, or any
    shared auth name behind `=`, each carrying a legacy scheme
    (`Bearer`/`Token`/`Basic`), an eligible unknown scheme with a proved
    credential, horizontal whitespace, and a non-empty value, or an
    already-redacted `***` value at a legacy redacted boundary.
    """
    if _legacy_redacted_auth_header_frame_at(text, pos, word_only=word_only):
        return True
    m = _LEGACY_AUTH_ANCHOR_FRAME_RE.match(text, pos)
    if m is None:
        return _legacy_unknown_scheme_frame_at(text, pos, word_only=word_only)
    if word_only:
        return m.group("word") is not None and _auth_word_left_boundary_ok(text, pos)
    if m.group("word") is not None:
        return _auth_word_left_boundary_ok(text, pos)
    if not _header_left_boundary_ok(text, pos):
        return False
    if m.group("named") is not None:
        named_ws = m.group("named_ws") or ""
        if "\\" in named_ws and not (pos > 0 and text[pos - 1] in "?&"):
            return False
        value_is_quoted = bool(m.group("named_val_quote")) or (
            _wrapper_quote_frame(text, pos, bool(m.group("named_key_quote")))
            is not None
        )
        if not value_is_quoted and m.group("first") == "&":
            return False
    return True


def _is_legacy_auth_header_anchor_at(text: str, pos: int) -> bool:
    """Whether `pos` opens an owner-valid legacy auth-header anchor, including
    a hyphen-prefixed `*Authorization:` suffix such as `X-Authorization:` and
    CPython-IGNORECASE Unicode-folded header names."""
    if _legacy_auth_header_frame_at(text, pos):
        return True
    n = len(text)
    end = min(pos + _MAX_STRICT_ANCHOR_LEN + 1, n)
    j = pos
    while j < end:
        ch = text[j]
        if (
            ch == "-"
            and j > pos
            and _legacy_auth_header_frame_at(text, j + 1, word_only=True)
        ):
            return True
        if ch not in _STRICT_FIELD_NAME:
            return False
        j += 1
    return False


def _anchor_prefix_end(
    text: str,
    start: int,
    end: int,
    anchors: _PreservedAnchors,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> int | None:
    """Clamp a bare candidate value `(start, end)` so it never overwrites a
    valid PEM private-key header or any anchor enabled in `anchors`.

    Returns `None` when `start` opens such an anchor, when an already-redacted
    `***` prefix sits immediately before one (preventing `***Cookie:` from
    clamping at the third `*` into `**` and growing once to `****Cookie:`), or
    when an anchor-introducing separator sits at `start`."""
    if _is_anchor_at(text, start, anchors, query_field, memo):
        return None
    if text.startswith("***", start, end) and _is_anchor_at(
        text, start + 3, anchors, query_field, memo
    ):
        return None
    i = start
    legacy_name_start: int | None = None
    legacy_name_separator: int | None = None
    while i < end:
        ch = text[i]
        if anchors.auth_legacy:
            # Recognize an arbitrarily long hyphen-prefixed legacy header's
            # bounded suffix during this forward walk, without an unbounded
            # look-ahead at every character.
            if (
                ch == "-"
                and legacy_name_start is not None
                and legacy_name_start < i
                and _legacy_auth_header_frame_at(text, i + 1, word_only=True)
            ):
                if legacy_name_start == start + 3 and text.startswith(
                    "***", start, end
                ):
                    return None
                anchor_start = (
                    legacy_name_separator
                    if legacy_name_separator is not None
                    else legacy_name_start
                )
                return anchor_start if anchor_start > start else None
            if _is_ascii_alnum(ch):
                if legacy_name_start is None:
                    legacy_name_start = i
            elif ch not in "_.-":
                legacy_name_start = None
                legacy_name_separator = i
        if _is_anchor_separator_at(text, i, anchors, query_field, memo):
            return i if i > start else None
        i += 1
    return end


def _is_strict_field_start(
    text: str,
    i: int,
    anchors: _PreservedAnchors,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether the horizontal-whitespace run at `i` opens a following
    owner-valid anchor or non-anchor `name = value` field."""
    name_start = _skip_hspace(text, i)
    return _is_strict_field_or_delegable_anchor_at(
        text, name_start, anchors, query_field, memo
    )


def _api_key_headers_spans(
    text: str, anchors: _PreservedAnchors
) -> list[tuple[int, int]]:
    """The `api_key_headers` pass's edits: the six `*api-key`/`api_key`
    header values, each bare value failing closed across its RFC 9110
    comma-OWS list."""
    anchors = anchors._replace(auth_legacy=False)

    def value_at(
        candidate_text: str,
        value_start: int,
        frame_start: int,
        frame: tuple[str, str],
        bare_kind: str,
        reclassified_wrapper: _QuoteFrame | None,
        enclosing_wrapper: _QuoteFrame | None,
        raw_value_start: int,
        key_had_closing_quote: bool,
        memo: _AnchorScanMemo,
    ) -> tuple[int, int] | None:
        return _strict_opaque_value(
            candidate_text,
            value_start,
            frame_start,
            frame,
            bare_kind,
            anchors,
            memo,
            reclassified_wrapper=reclassified_wrapper,
            enclosing_wrapper=enclosing_wrapper,
            raw_value_start=raw_value_start,
            key_had_closing_quote=key_had_closing_quote,
        )

    return _header_lane_spans(
        text,
        _API_KEY_HEADER_NAMES,
        value_at,
        strict_wrapper=True,
        anchors=anchors,
        array_lane=_ARRAY_LANE_API_KEY,
    )


def _api_key_headers_mask(
    text: str, anchors: _PreservedAnchors
) -> str:
    """The `api_key_headers` pass: preserve the header frame verbatim and mask
    every value to `***`."""
    return _splice_spans(text, _api_key_headers_spans(text, anchors))


def _api_key_owner_outcome(
    text: str,
    name_start: int,
    eq: int,
    api_key_anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> tuple[str, int, tuple[int, int] | None]:
    """Mirror the live `api_key_headers` owner probe for one query anchor:
    `(outcome, owned_end, owner_span)` where outcome is `span`,
    `preserved_prefix`, `declined`, or `unowned`."""
    (
        frame,
        frame_val_start,
        raw_value_start,
        key_had_closing_quote,
        empty_wrapper_closer,
        enclosing_wrapper,
    ) = _auth_value_frame_at(text, name_start, eq, False, memo)
    leading_escape_skipped = "\\" in text[eq + 1 : frame_val_start]
    if empty_wrapper_closer:
        return "declined", frame_val_start, None
    bare_kind = "uri_query"
    span = _strict_opaque_value(
        text,
        frame_val_start,
        name_start,
        frame,
        bare_kind,
        api_key_anchors,
        memo,
        raw_value_start=raw_value_start,
        key_had_closing_quote=key_had_closing_quote,
        enclosing_wrapper=enclosing_wrapper,
    )
    if span is not None:
        start, end = span
        if frame[0] == "bare" and frame[1] == "=":
            owned_end = _strict_bare_query_value_end(
                text,
                start,
                end,
                bare_kind,
                frame_val_start,
                api_key_anchors,
                memo,
            )
            owner_span = (start, owned_end)
        elif start == frame_val_start:
            kind, quote = frame
            closes = (
                kind in ("quoted", "wrapper_quoted") and end < len(text) and text[end] == quote
            ) or (
                kind == "escaped_quoted" and text[end : end + 2] == "\\" + quote
            ) or (
                kind == "double_escaped_quoted"
                and text[end : end + 3] == "\\\\" + quote
            )
            owned_end = end + _auth_frame_closer_len(kind) if closes else end
            owner_span = (start, end)
        else:
            owned_end = end
            owner_span = (start, end)
        if _is_correlation_token(text[owner_span[0] : owner_span[1]]):
            return "preserved_prefix", owned_end, None
        return "span", owned_end, owner_span
    kind, quote = frame
    if kind in ("quoted", "wrapper_quoted", "escaped_quoted", "double_escaped_quoted"):
        closer = _find_auth_quote_closer(
            text, frame_val_start, kind, quote, True, memo.quote_closer
        )
        owned = (
            frame_val_start
            if closer is None
            else closer + _auth_frame_closer_len(kind)
        )
    else:
        pres = _strict_preserved_prefix_end(
            text, frame_val_start, api_key_anchors, True, memo
        )
        owned = frame_val_start if pres is None else pres
    if owned > frame_val_start:
        return "preserved_prefix", owned, None
    if leading_escape_skipped:
        return "unowned", owned, None
    return "declined", owned, None


def _merge_overlapping_spans(
    *lists: list[tuple[int, int]],
) -> list[tuple[int, int]]:
    """Merge any number of start-sorted span lists in O(total spans),
    unioning strictly overlapping spans (`span[0] < last[1]`) while keeping
    adjacent spans distinct."""
    merged: list[tuple[int, int]] = []
    cursors = [0] * len(lists)
    while True:
        pick: tuple[int, tuple[int, int]] | None = None
        for index, spans in enumerate(lists):
            if cursors[index] < len(spans):
                span = spans[cursors[index]]
                if pick is None or span[0] < pick[1][0]:
                    pick = (index, span)
        if pick is None:
            return merged
        index, span = pick
        cursors[index] += 1
        if merged and span[0] < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], span[1]))
            continue
        merged.append(span)


def _splice_spans(text: str, spans: list[tuple[int, int]]) -> str:
    if not spans:
        return text
    out: list[str] = []
    cursor = 0
    for start, end in spans:
        out.append(text[cursor:start])
        out.append("***")
        cursor = end
    out.append(text[cursor:])
    return "".join(out)


def _auth_bearer_mask(
    text: str,
    *,
    auth_headers: bool,
    bare_bearer: bool,
    auth_headers_extended: bool = False,
    auth_headers_strict: bool = False,
    bare_bearer_strict: bool = False,
    cookie_headers: bool = False,
    oauth_tokens: bool = False,
    api_key_headers: bool = False,
) -> str:
    """The combined auth-header pass: `auth_headers_strict` subsumes
    `auth_headers_extended` and pairs with `auth_headers` as a legacy
    complement outside strict-owned header frames, while `bare_bearer` and
    `bare_bearer_strict` stay independent overlap-union lanes. Every value
    span is spliced once, and non-strict scanners preserve the anchors owned
    by the selected companion lanes (and every valid PEM private-key header)."""
    anchors = _PreservedAnchors(
        cookie=cookie_headers,
        oauth=oauth_tokens,
        api_key=api_key_headers,
        auth_strict=auth_headers_strict,
        auth_extended=auth_headers_extended,
        auth_legacy=auth_headers,
    )
    lists: list[list[tuple[int, int]]] = []
    if auth_headers_strict:
        if auth_headers:
            strict_frames: list[tuple[int, int]] = []
            lists.append(_auth_headers_strict_spans(text, strict_frames, anchors))
            lists.append(
                _auth_headers_strict_complement_spans(text, strict_frames, anchors)
            )
        else:
            lists.append(_auth_headers_strict_spans(text, anchors=anchors))
    elif auth_headers_extended:
        if auth_headers:
            lists.append(_auth_headers_rule_spans(text, anchors))
        lists.append(_auth_headers_extended_spans(text, anchors))
    elif auth_headers:
        lists.append(_auth_headers_rule_spans(text, anchors))
    if bare_bearer:
        lists.append(_auth_bearer_spans(text, _bare_bearer_value))
    if bare_bearer_strict:
        lists.append(_auth_bearer_spans(text, _bare_bearer_strict_value))
    return _splice_spans(text, _merge_overlapping_spans(*lists))


# `cookie_headers`: HTTP `Cookie` and `Set-Cookie` headers. `_COOKIE_HEADER_NAMES`
# is defined alongside the other header tables above.
_COOKIE_NAME_CHARS: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-$~+"
)
_ASCII_WORD_CHARS: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
)


def _cookie_enclosing_quote_frame_before(
    text: str, at: int
) -> tuple[str, int] | None:
    """The quote spelling and opener enclosing `at` on its line, if any."""
    line_start = max(text.rfind("\n", 0, at), text.rfind("\r", 0, at)) + 1
    quote: str | None = None
    opener: int | None = None
    i = line_start
    while i < at:
        ch = text[i]
        if ch == "\\":
            run_start = i
            while i < at and text[i] == "\\":
                i += 1
            if (i - run_start) % 2 == 1 and i < at:
                i += 1
            continue
        if quote is not None:
            if ch == quote:
                quote = None
                opener = None
        elif ch in "\"'":
            quote = ch
            opener = i
        i += 1
    if quote is None or opener is None:
        return None
    return quote, opener


def _cookie_enclosing_quote_before(text: str, at: int) -> str | None:
    """The quote spelling enclosing `at` on its line, if any."""
    frame = _cookie_enclosing_quote_frame_before(text, at)
    return frame[0] if frame is not None else None


def _cookie_enclosing_plain_repr_before(
    text: str, at: int, outer_quote: str
) -> bool:
    """Whether a plain JSON string encloses one complete Python-repr string."""
    frame = _cookie_enclosing_quote_frame_before(text, at)
    if frame is None:
        return False
    quote, opener = frame
    if quote != outer_quote or opener + 1 >= len(text):
        return False
    repr_quote = text[opener + 1]
    if quote != '"' or repr_quote != "'":
        return False
    outer_end = _wrapper_json_string_end_with_stride(text, opener, quote, 0, 1)
    if outer_end is None or outer_end < opener + 4 or text[outer_end - 2] != repr_quote:
        return False
    final_quote = outer_end - 2
    i = opener + 2
    while i < final_quote:
        if text[i] == repr_quote:
            return False
        if text[i] != "\\":
            i += 1
            continue
        run_start = i
        while i < final_quote and text[i] == "\\":
            i += 1
        slashes = i - run_start
        if i < final_quote and text[i] == repr_quote:
            if slashes % 2 == 1:
                return False
            if (slashes // 2) % 2 == 1:
                i += 1
                continue
            return i == final_quote
        if slashes % 2 == 1 and i < final_quote:
            i += 1
    return True


def _cookie_encoded_closer_is_strong(
    text: str,
    quote_pos: int,
    quote: str,
    arity: int,
    memo: _QuoteCloserMemo,
) -> bool:
    """Whether a quote closing an encoded string of `arity` backslashes
    validates as a serialized record boundary, including complete sibling
    tails and shallower or plain cross-quote enclosing closers."""
    n = len(text)
    while True:
        if _wrapper_closer_is_strong(text, quote_pos, quote, arity, memo):
            return True
        i = _skip_serialized_json_ws(text, quote_pos + 1, arity)
        if i < n and text[i] == ",":
            key_start = _skip_serialized_json_ws(text, i + 1, arity)
            end = None
            for stride in (arity + 1, arity + 2):
                end = None
                key_end = _wrapper_json_string_end_with_stride(
                    text, key_start, quote, arity, stride
                )
                if key_end is not None:
                    colon = _skip_serialized_json_ws(text, key_end, arity)
                    if colon < n and text[colon] == ":":
                        value_start = _skip_serialized_json_ws(text, colon + 1, arity)
                        end = _wrapper_json_object_tail_end_with_stride(
                            text, value_start, quote, arity, stride
                        )
                if end is None:
                    end = _wrapper_json_array_tail_end_with_stride(
                        text, key_start, quote, arity, stride
                    )
                if end is not None:
                    break
            if end is None:
                return False
            i = _skip_serialized_json_ws(text, end, arity)
        while i < n and text[i] in "}])":
            i += 1
            i = _skip_serialized_json_ws(text, i, arity)
        if i >= n or text[i] in "\r\n":
            return True
        run_start = i
        while i < n and text[i] == "\\":
            i += 1
        marker_arity = i - run_start
        if i >= n or text[i] not in "\"'":
            return False
        cross_plain_repr_frame = (
            arity == 0 and marker_arity == 0 and text[i] != quote
        )
        if marker_arity >= arity and not cross_plain_repr_frame:
            return False
        if cross_plain_repr_frame and text[i + 1 : i + 2] in (
            "",
            "\r",
            "\n",
            " ",
            "\t",
        ):
            return True
        quote_pos = i
        quote = text[i]
        arity = marker_arity


def _cookie_serialized_string_end(
    text: str, start: int, at: int, quote: str, arity: int
) -> int | None:
    """End of a JSON- or repr-doubled serialized string enclosing `start`."""
    for stride in (arity + 1, arity + 2):
        end = _wrapper_json_string_end_with_stride(text, at, quote, arity, stride)
        if end is not None and end - 1 - arity > start:
            return end
    return None


def _cookie_enclosing_encoded_frame_record(
    text: str,
    start: int,
    memo: _AnchorScanMemo,
) -> tuple[str, int, int, int] | None:
    """The innermost validated escaped serialized-string frame enclosing
    `start` (serializer escape depth >= 1), as quote, arity, and content
    end."""
    n = len(text)
    line_start = max(text.rfind("\n", 0, start), text.rfind("\r", 0, start)) + 1
    i = line_start
    found: tuple[str, int, int, int] | None = None
    while i < start:
        if text[i] != "\\":
            i += 1
            continue
        run_start = i
        while i < n and text[i] == "\\":
            i += 1
        arity = i - run_start
        if i >= start or i >= n or arity == 0 or text[i] not in "\"'":
            continue
        quote = text[i]
        end = _cookie_serialized_string_end(text, start, run_start, quote, arity)
        if end is None:
            continue
        closer_quote_pos = end - 1
        closer_run_start = closer_quote_pos - arity
        if closer_run_start <= start:
            continue
        if not _cookie_encoded_closer_is_strong(
            text, closer_quote_pos, quote, arity, memo.quote_closer
        ):
            continue
        if _cookie_enclosing_quote_before(text, run_start) is None:
            continue
        found = (quote, arity, closer_run_start, run_start)
    return found


def _cookie_enclosing_encoded_frame(
    text: str,
    start: int,
    memo: _AnchorScanMemo,
) -> tuple[str, int] | None:
    frame = _cookie_enclosing_encoded_frame_record(text, start, memo)
    if frame is None:
        return None
    return frame[0], frame[1]


def _cookie_encoded_frame_content_end(
    text: str, start: int, field_start: int, memo: _AnchorScanMemo
) -> int | None:
    frame = _cookie_enclosing_encoded_frame_record(text, start, memo)
    if frame is None or frame[3] >= field_start:
        return None
    return frame[2]


def _cookie_inner_quote_step(slashes: int) -> int | None:
    """The backslash stride between successive raw escape levels for an
    escaped inner cookie quote opened by `slashes` backslashes."""
    if slashes == 0:
        return None
    plus_one = slashes + 1
    if plus_one & (plus_one - 1) == 0:
        return plus_one
    plus_two = slashes + 2
    if plus_two & (plus_two - 1) == 0:
        return plus_two
    return None


def _cookie_inner_quote_closes(slashes: int, baseline: int, step: int) -> bool:
    """Whether an inner escaped quote run closes an inner quote opened at
    `baseline` slashes with the given stride."""
    if slashes < baseline or (slashes - baseline) % step != 0:
        return False
    return ((slashes - baseline) // step) % 2 == 0


def _cookie_inner_quote_boundary(text: str, run_start: int, start: int) -> bool:
    return run_start == start or (
        run_start > 0 and text[run_start - 1] in "= \t,;"
    )


def _cookie_bare_after_inner_quote_stop(
    text: str,
    after_quote: int,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether an inner cookie-attribute quote consumed at `after_quote` ends
    the bare cookie value instead of continuing into comma-joined content."""
    n = len(text)
    k = _skip_hspace(text, after_quote)
    if k >= n or text[k] in "\r\n":
        return True
    ch = text[k]
    if ch in "}]":
        return True
    if ch == ")":
        return _is_strict_outer_quote_closer(text, k, False, memo, _ANCHORS_NONE)
    if ch == ",":
        nxt = _skip_hspace(text, k + 1)
        frame = _quote_frame_at(text, nxt)
        if frame is None:
            return False
        _, open_len = frame
        return _is_complete_following_quoted_key(
            text, nxt + open_len, False, memo
        )
    return False


def _cookie_wrapper_quoted_values_have_comma(text: str, start: int) -> bool:
    cursor = start
    while True:
        candidate = cursor
        found = None
        while candidate + 2 < len(text):
            if (
                text.startswith("\\\\", candidate)
                and text[candidate + 2] in "\"'"
                and (
                    candidate == start
                    or text[candidate - 1] in "= \t,;"
                )
            ):
                found = candidate
                break
            candidate += 1
        if found is None:
            return False
        quote = text[found + 2]
        element_end = None
        for stride in (3, 4):
            element_end = _wrapper_json_string_end_with_stride(
                text, found, quote, 2, stride
            )
            if element_end is not None:
                break
        if element_end is None:
            return False
        if "," in text[found + 3 : element_end - 3]:
            return True
        cursor = element_end


def _cookie_value_end(
    text: str,
    start: int,
    frame_kind: str,
    frame_quote: str,
    memo: _AnchorScanMemo,
) -> int:
    """The exclusive end of one cookie value under its framing."""
    n = len(text)
    if frame_kind == "wrapper" and _cookie_wrapper_quoted_values_have_comma(
        text, start
    ):
        frame_kind = "bare"
    if frame_kind in ("quoted", "wrapper"):
        return _scan_header_container_closer(
            text, start, frame_quote, False, memo.quote_closer
        )[1]
    i = start
    if frame_kind == "bare":
        encoded_frame = _cookie_enclosing_encoded_frame_record(text, start, memo)
        open_quote: str | None = None
        escaped_open_quote: tuple[str, int, int] | None = None
        last_escaped_quote_run: int | None = None
        enclosing_quote: str | None = None
        enclosing_checked = False
        while i < n:
            ch = text[i]
            if ch in "\r\n":
                return i
            if ch == "\\":
                run_start = i
                while i < n and text[i] == "\\":
                    i += 1
                slashes = i - run_start
                if i >= n:
                    return n
                nxt = text[i]
                if nxt in "nr":
                    if slashes % 2 == 1:
                        return i - 1
                    continue
                if nxt in "\"'":
                    previous_run = last_escaped_quote_run
                    last_escaped_quote_run = slashes
                    if previous_run is not None and slashes < previous_run:
                        after = _skip_hspace(text, i + 1)
                        if (
                            after < n
                            and text[after] == ","
                            and _is_quoted_key_member_sibling(
                                text,
                                after + 1,
                                False,
                                False,
                                True,
                                None,
                                memo.quote_closer,
                            )
                        ):
                            return i
                    if (
                        encoded_frame is not None
                        and nxt == encoded_frame[0]
                        and run_start == encoded_frame[2]
                    ):
                        return run_start
                    if escaped_open_quote is not None:
                        open_char, baseline, step = escaped_open_quote
                        if nxt == open_char and _cookie_inner_quote_closes(
                            slashes, baseline, step
                        ):
                            escaped_open_quote = None
                        i += 1
                        continue
                    if slashes % 2 == 1:
                        if (
                            open_quote is None
                            and _cookie_inner_quote_boundary(text, run_start, start)
                        ):
                            step = _cookie_inner_quote_step(slashes)
                            if step is not None:
                                escaped_open_quote = (nxt, slashes, step)
                        i += 1
                        continue
                    if open_quote == nxt:
                        open_quote = None
                        i += 1
                        if _cookie_bare_after_inner_quote_stop(text, i, memo):
                            return i
                        continue
                    if open_quote is None and _cookie_inner_quote_boundary(
                        text, run_start, start
                    ):
                        step = _cookie_inner_quote_step(slashes)
                        if step is not None:
                            escaped_open_quote = (nxt, slashes, step)
                            i += 1
                            continue
                    decision = _classify_cookie_bare_even_quote_suffix(
                        text, i, nxt, memo.quote_closer
                    )
                    if decision == "close":
                        return i
                    i += 1
                    continue
                if slashes % 2 == 1:
                    i += 1
                last_escaped_quote_run = slashes
                continue
            if ch in "\"'":
                if open_quote == ch:
                    open_quote = None
                    i += 1
                    if _cookie_bare_after_inner_quote_stop(text, i, memo):
                        return i
                    continue
                if open_quote is not None:
                    if not enclosing_checked:
                        enclosing_quote = _cookie_enclosing_quote_before(text, start)
                        enclosing_checked = True
                    if enclosing_quote == ch and _is_json_outer_quote_closer(
                        text, i, memo.quote_closer
                    ):
                        return i
                    i += 1
                    continue
                if not enclosing_checked:
                    enclosing_quote = _cookie_enclosing_quote_before(text, start)
                    enclosing_checked = True
                structural_quote = enclosing_quote == ch or (
                    ch == '"'
                    and enclosing_quote is not None
                    and _is_json_outer_quote_closer(text, i, memo.quote_closer)
                )
                k = _skip_hspace(text, i + 1)
                if structural_quote and (
                    k >= n
                    or text[k] in ",}]\r\n"
                    or (
                        text[k] in "\"'"
                        and _is_strict_outer_quote_closer(
                            text, k + 1, False, memo, _ANCHORS_NONE
                        )
                    )
                ):
                    return i
                if (
                    structural_quote
                    and text[k] == ")"
                    and _is_strict_outer_quote_closer(
                        text, k, False, memo, _ANCHORS_NONE
                    )
                ):
                    return i
                if i == start or text[i - 1] in "= \t,;":
                    open_quote = ch
                i += 1
                continue
            i += 1
        return i
    # escaped
    quote = frame_quote
    while i < n:
        ch = text[i]
        if ch in "\r\n":
            break
        if ch == "\\":
            run_start = i
            while i < n and text[i] == "\\":
                i += 1
            slashes = i - run_start
            if i >= n:
                break
            nxt = text[i]
            if nxt == quote:
                if slashes == 1:
                    return run_start
                if (
                    slashes >= 5
                    and slashes % 4 == 1
                    and _classify_even_quote_suffix(
                        text, i, quote, False, memo.quote_closer
                    )
                    != "content"
                ):
                    return i - 1
                i += 1
                continue
            if nxt in "nr":
                if slashes % 2 == 1:
                    return i - 1
                continue
            if slashes % 2 == 1:
                i += 1
            continue
        i += 1
    return i



# --- serialized multi-value header arrays ----------------------------------------
#
# The per-element array tokenizer and lane resolvers mirror the Rust
# `src/scrub_impl/serialized_headers.rs` implementation one-to-one. The
# watermark is the only per-scan cache; `_QuoteCloserMemo` and
# `_AnchorScanMemo` carry no general span caches, apart from `_AnchorScanMemo`
# intentionally mirroring `serialized_wrapper_arities` wrapper-arity
# provenance so cache bugs cannot hide in the oracle.

_ARRAY_LANE_COOKIE = "cookie"
_ARRAY_LANE_API_KEY = "api_key"
_ARRAY_LANE_AUTH_BASIC = "auth_basic"
_ARRAY_LANE_AUTH_EXTENDED = "auth_extended"
_ARRAY_LANE_AUTH_STRICT = "auth_strict"

_ARRAY_REENTRY_LANES = frozenset(
    {_ARRAY_LANE_COOKIE, _ARRAY_LANE_AUTH_BASIC, _ARRAY_LANE_AUTH_EXTENDED}
)


class _ArrayWatermarkSlot(NamedTuple):
    seen_until: int = 0
    closed_nested_walk: bool = False


class _ArrayEncoding(NamedTuple):
    quote: str
    arity: int
    stride: int
    legacy: tuple[str, str] | None = None


class _ProseSpan(NamedTuple):
    content_start: int
    content_end: int
    embedded_arity: int
    embedded_stride: int


class _ArrayScanWatermark:
    """Six inline serializer-depth/quote slots bounding rescans of nested
    arrays, plus lazily populated arbitrary-arity slots, mirroring the Rust
    `ArrayScanWatermark`."""

    def __init__(self) -> None:
        self.slots = [_ArrayWatermarkSlot() for _ in range(6)]
        self.deep_slots: list[tuple[_ArrayEncoding, _ArrayWatermarkSlot]] = []

    def deep_slot(self, encoding: _ArrayEncoding) -> _ArrayWatermarkSlot:
        for candidate, slot in self.deep_slots:
            if candidate == encoding:
                return slot
        return _ArrayWatermarkSlot()

    def set_deep_slot(
        self, encoding: _ArrayEncoding, slot: _ArrayWatermarkSlot
    ) -> None:
        for index, (candidate, _) in enumerate(self.deep_slots):
            if candidate == encoding:
                self.deep_slots[index] = (encoding, slot)
                return
        self.deep_slots.append((encoding, slot))


class _ArrayScanOutcome(NamedTuple):
    scan_end: int
    emitted_any: bool
    has_prose_element: bool
    had_collision: bool
    unclosed_nested_walk: bool = False


class _ArrayString(NamedTuple):
    content_start: int
    content_end: int
    closer_end: int


def _array_key_slot(frame: tuple[str, str]) -> int:
    kind, quote = frame
    depth = (
        0
        if kind in ("quoted", "wrapper_quoted")
        else 1
        if kind == "escaped_quoted"
        else 2
        if kind == "double_escaped_quoted"
        else 0
    )
    return depth * 2 + (1 if quote == "'" else 0)


def _serialized_array_key_before(
    names: tuple[str, ...], text: str, colon: int, floor: int
) -> tuple[int, tuple[str, str]] | None:
    if colon > len(text) or floor > colon:
        return None
    before = colon
    while before > floor and text[before - 1] in " \t":
        before -= 1
    if before <= floor:
        return None
    quote_pos = before - 1
    quote = text[quote_pos]
    if quote not in "\"'":
        return None
    slashes = 0
    run_start = quote_pos
    while run_start > 0 and text[run_start - 1] == "\\":
        if slashes == 3:
            return None
        slashes += 1
        run_start -= 1
    if slashes == 0:
        frame = ("quoted", quote)
        close_len = 1
    elif slashes == 1:
        frame = ("escaped_quoted", quote)
        close_len = 2
    elif slashes == 2:
        frame = ("double_escaped_quoted", quote)
        close_len = 3
    else:
        return None
    name_end = before - close_len
    if name_end < floor:
        return None
    name_start = None
    for name in names:
        if name_end < len(name):
            continue
        cand = name_end - len(name)
        if cand >= floor and _ascii_lower(text[cand:name_end]) == name:
            name_start = cand
            break
    if name_start is None:
        return None
    open_start = name_start - close_len
    if open_start < floor:
        return None
    if open_start > 0 and text[open_start - 1] == "\\":
        return None
    kind, quote = frame
    opener_matches = (
        (kind == "quoted" and text[open_start] == quote)
        or (
            kind == "escaped_quoted"
            and text[open_start] == "\\"
            and open_start + 1 < len(text)
            and text[open_start + 1] == quote
        )
        or (
            kind == "double_escaped_quoted"
            and text[open_start] == "\\"
            and open_start + 2 < len(text)
            and text[open_start + 1] == "\\"
            and text[open_start + 2] == quote
        )
    )
    if not opener_matches:
        return None
    if open_start > 0 and text[open_start - 1] in _ASCII_WORD_CHARS:
        return None
    return name_start, frame


def _serialized_array_key_with_arity_before(
    names: tuple[str, ...],
    text: str,
    colon: int,
    floor: int,
    arity: int,
    stride: int,
) -> tuple[int, _ArrayEncoding] | None:
    if colon > len(text) or floor > colon or arity < 3:
        return None
    before = colon
    while before > floor and text[before - 1] in " \t":
        before -= 1
    if before <= floor:
        return None
    quote_pos = before - 1
    quote = text[quote_pos]
    if quote not in "\"'":
        return None
    run_start = quote_pos - arity
    if run_start < floor or text[run_start:quote_pos] != "\\" * arity:
        return None
    if run_start > 0 and text[run_start - 1] == "\\":
        return None
    name_end = run_start
    name_start = None
    for name in names:
        if name_end < len(name):
            continue
        cand = name_end - len(name)
        if cand >= floor and _ascii_lower(text[cand:name_end]) == name:
            name_start = cand
            break
    if name_start is None:
        return None
    close_len = arity + 1
    open_start = name_start - close_len
    if open_start < floor or text[name_start - 1] != quote:
        return None
    if text[open_start : name_start - 1] != "\\" * arity:
        return None
    if open_start > 0 and text[open_start - 1] == "\\":
        return None
    if open_start > 0 and text[open_start - 1] in _ASCII_WORD_CHARS:
        return None
    return name_start, _ArrayEncoding(quote, arity, stride, None)


def _encoded_deep_array_shape(
    text: str, at: int, memo: _AnchorScanMemo
) -> tuple[int, int] | None:
    frame = _cookie_enclosing_encoded_frame(text, at, memo)
    if frame is None:
        return None
    _quote, arity = frame
    if arity <= 0:
        return None
    stride = arity + 1 if arity % 2 == 1 else arity + 2
    return arity + stride, stride * 2


def _serialized_auth_array_at_any_arity(
    text: str, pos: int
) -> tuple[int, _ArrayEncoding, int] | None:
    n = len(text)
    if pos >= n or not _is_ascii_letter(text[pos]):
        return None
    for name in _AUTH_HEADER_NAMES:
        name_end = pos + len(name)
        if name_end > n or _ascii_lower(text[pos:name_end]) != name:
            continue
        quote_pos = name_end
        while quote_pos < n and text[quote_pos] == "\\":
            quote_pos += 1
        arity = quote_pos - name_end
        if arity < 3 or quote_pos >= n or text[quote_pos] not in "\"'":
            continue
        colon = _skip_hspace(text, quote_pos + 1)
        if text[colon : colon + 1] != ":":
            continue
        bracket_pos = _skip_hspace(text, colon + 1)
        if text[bracket_pos : bracket_pos + 1] != "[":
            continue
        key = _serialized_array_key_with_arity_before(
            _AUTH_HEADER_NAMES,
            text,
            colon,
            max(0, pos - (arity + 1)),
            arity,
            arity + 1 if arity % 2 == 1 else arity + 2,
        )
        if key is not None and key[0] == pos:
            return colon, key[1], bracket_pos
    return None


class _AuthArrayProseContext:
    __slots__ = ("array_end", "cursor", "current", "unclosed_nested_walk")

    def __init__(
        self,
        array_end: int,
        cursor: _ArrayProseCursor,
        unclosed_nested_walk: bool = False,
    ) -> None:
        self.array_end = array_end
        self.cursor = cursor
        self.current: _ProseSpan | None = None
        self.unclosed_nested_walk = unclosed_nested_walk


class _ProseLookup(NamedTuple):
    span: _ProseSpan | None
    jump: int | None
    skip_scalar: bool = False


def _active_array_prose_context(
    pos: int,
    root_prose: _AuthArrayProseContext | None,
    nested_prose: list[_AuthArrayProseContext],
) -> tuple[_AuthArrayProseContext | None, _AuthArrayProseContext | None]:
    while nested_prose and pos >= nested_prose[-1].array_end:
        nested_prose.pop()
    if not nested_prose and root_prose is not None and pos >= root_prose.array_end:
        root_prose = None
    context = nested_prose[-1] if nested_prose else root_prose
    return context, root_prose


def _active_prose_at(
    pos: int,
    root_prose: _AuthArrayProseContext | None,
    nested_prose: list[_AuthArrayProseContext],
    unclosed_nested_collision: bool = True,
) -> tuple[_ProseLookup, _AuthArrayProseContext | None]:
    context, root_prose = _active_array_prose_context(
        pos, root_prose, nested_prose
    )
    if context is None:
        return _ProseLookup(None, None), root_prose
    while True:
        if context.current is None:
            context.current = context.cursor.next()
        span = context.current
        if span is None:
            if context.unclosed_nested_walk and unclosed_nested_collision:
                return _ProseLookup(None, None, True), root_prose
            return _ProseLookup(None, context.array_end), root_prose
        if span.content_end <= pos:
            context.current = None
            continue
        if pos < span.content_start:
            if context.unclosed_nested_walk and unclosed_nested_collision:
                return _ProseLookup(None, None, True), root_prose
            return _ProseLookup(None, span.content_start), root_prose
        return _ProseLookup(span, None), root_prose


def _push_prose_context(
    root_prose: _AuthArrayProseContext | None,
    nested_prose: list[_AuthArrayProseContext],
    context: _AuthArrayProseContext,
) -> _AuthArrayProseContext | None:
    if root_prose is None:
        return context
    nested_prose.append(context)
    return root_prose


def _skip_serialized_array_ws(text: str, i: int) -> int:
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
        elif ch == "\\":
            run_end = i
            while run_end < n and text[run_end] == "\\":
                run_end += 1
            if run_end < n and text[run_end] in "nrt":
                i = run_end + 1
            else:
                break
        else:
            break
    return i


def _is_serialized_array_ws_at(text: str, pos: int) -> bool:
    if pos >= len(text):
        return False
    if text[pos] in " \t\r\n":
        return True
    if text[pos] == "\\":
        run_end = pos
        while run_end < len(text) and text[run_end] == "\\":
            run_end += 1
        return run_end < len(text) and text[run_end] in "nrt"
    return False


def _is_serialized_scalar_delimiter(text: str, pos: int) -> bool:
    if pos >= len(text):
        return True
    if text[pos] in ",]}":
        return True
    return _is_serialized_array_ws_at(text, pos)


def _classify_array_element_even_quote_suffix(
    text: str, quote_pos: int
) -> str:
    after = quote_pos + 1
    if after >= len(text) or text[after] in "\r\n":
        return "close"
    ws = _skip_serialized_array_ws(text, after)
    if ws >= len(text) or text[ws] in "]}:":
        return "close"
    if text[ws] == ",":
        nxt = _skip_serialized_array_ws(text, ws + 1)
        if nxt >= len(text):
            return "close"
        if text[nxt] in "]}{[\"'":
            return "close"
        for literal in ("null", "true", "false", "None", "True", "False"):
            if text.startswith(literal, nxt) and _is_serialized_scalar_delimiter(
                text, nxt + len(literal)
            ):
                return "close"
        number_end = _json_number_end(text, nxt)
        if number_end is not None and _is_serialized_scalar_delimiter(
            text, number_end
        ):
            return "close"
        return "content"
    return "content"


def _array_string_opener(
    text: str, pos: int, depth: int
) -> tuple[tuple[str, str], int] | None:
    n = len(text)
    if depth == 0:
        if pos < n and text[pos] in "\"'":
            return ("quoted", text[pos]), 1
        return None
    if depth == 1:
        if (
            pos + 1 < n
            and text[pos] == "\\"
            and text[pos + 1] in "\"'"
        ):
            return ("escaped_quoted", text[pos + 1]), 2
        return None
    if depth == 2:
        if (
            pos + 2 < n
            and text[pos] == "\\"
            and text[pos + 1] == "\\"
            and text[pos + 2] in "\"'"
        ):
            return ("double_escaped_quoted", text[pos + 2]), 3
    return None


def _array_escape_stride(
    text: str, bracket_pos: int, frame: tuple[str, str]
) -> int:
    """The raw backslashes between serializer escape levels for one array."""
    kind, quote = frame
    if kind == "quoted":
        enclosing = _cookie_enclosing_quote_before(text, bracket_pos)
        return 2 if enclosing is not None and enclosing != quote else 1
    if kind == "escaped_quoted":
        return 4 if _cookie_enclosing_plain_repr_before(text, bracket_pos, quote) else 2
    if kind == "double_escaped_quoted":
        return 4
    return 1


def _scan_array_string(
    text: str,
    content_start: int,
    frame: tuple[str, str],
    escape_stride: int,
    memo: _AnchorScanMemo,
) -> tuple[_ArrayString, bool]:
    n = len(text)
    kind, quote = frame
    i = content_start
    if kind == "quoted":
        while i < n:
            ch = text[i]
            if ch in "\r\n":
                break
            if ch == quote:
                return _ArrayString(content_start, i, i + 1), True
            if ch == "\\":
                run_start = i
                while i < n and text[i] == "\\":
                    i += 1
                slashes = i - run_start
                if i >= n:
                    continue
                if text[i] == quote:
                    quote_pos = i
                    if (
                        slashes % escape_stride != 0
                        or (slashes // escape_stride) % 2 == 1
                    ):
                        i = quote_pos + 1
                        continue
                    if (
                        _classify_array_element_even_quote_suffix(text, quote_pos)
                        == "close"
                    ):
                        return _ArrayString(
                            content_start, quote_pos, quote_pos + 1
                        ), True
                    i = quote_pos + 1
                    continue
                continue
            i += 1
    elif kind in ("escaped_quoted", "double_escaped_quoted"):
        arity = 1 if kind == "escaped_quoted" else 2
        while i < n:
            ch = text[i]
            if ch in "\r\n":
                break
            if ch == "\\":
                run_start = i
                while i < n and text[i] == "\\":
                    i += 1
                slashes = i - run_start
                if i >= n:
                    continue
                if text[i] == quote:
                    quote_pos = i
                    inner_bytes = slashes - arity
                    if slashes < arity or inner_bytes % escape_stride != 0:
                        if slashes % 2 == 0:
                            break
                        i = quote_pos + 1
                        continue
                    if (inner_bytes // escape_stride) % 2 == 1:
                        i = quote_pos + 1
                        continue
                    return _ArrayString(
                        content_start, quote_pos - arity, quote_pos + 1
                    ), True
                continue
            if ch == quote:
                break
            i += 1
    stop = min(i, n)
    return _ArrayString(content_start, stop, stop), False


def _array_encoding_from_legacy(
    text: str, bracket_pos: int, frame: tuple[str, str]
) -> _ArrayEncoding:
    kind, quote = frame
    stride = _array_escape_stride(text, bracket_pos, frame)
    arity = (
        0
        if kind in ("quoted", "wrapper_quoted")
        else 1
        if kind == "escaped_quoted"
        else 2
        if kind == "double_escaped_quoted"
        else 0
    )
    return _ArrayEncoding(quote, arity, stride, frame)


def _array_encoding_stride_for_arity(arity: int) -> int:
    return arity + 1 if arity % 2 == 1 else arity + 2


def _array_string_opener_encoded(
    text: str, pos: int, encoding: _ArrayEncoding
) -> tuple[tuple[str, str] | None, int] | None:
    if encoding.legacy is not None:
        opened = _array_string_opener(
            text, pos, _array_key_frame_depth(encoding.legacy)
        )
        if opened is None:
            return None
        frame, open_len = opened
        return frame, open_len
    quote_pos = pos + encoding.arity
    if quote_pos >= len(text):
        return None
    if text[pos:quote_pos] != "\\" * encoding.arity:
        return None
    if text[quote_pos] != encoding.quote:
        return None
    return None, encoding.arity + 1


def _serialized_json_escape_end(
    text: str, pos: int, quote: str, limit: int
) -> int | None:
    if pos >= limit or pos >= len(text):
        return None
    ch = text[pos]
    simple = (
        ch in "\"'\\/bfnrt" if quote == '"' else ch in "\"'\\/abfnrtv"
    )
    if simple:
        return pos + 1
    if quote == "'" and ch in "01234567":
        end = pos + 1
        while end < limit and end < pos + 3 and text[end] in "01234567":
            end += 1
        return end
    if ch == "u":
        digits = 4
    elif quote == "'" and ch == "x":
        digits = 2
    elif quote == "'" and ch == "U":
        digits = 8
    else:
        return None
    end = pos + 1 + digits
    if end <= limit and all(c in "0123456789abcdefABCDEF" for c in text[pos + 1 : end]):
        return end
    return None


def _scan_array_string_encoded(
    text: str,
    content_start: int,
    legacy_frame: tuple[str, str] | None,
    encoding: _ArrayEncoding,
    memo: _AnchorScanMemo,
) -> tuple[_ArrayString, bool]:
    if legacy_frame is not None:
        return _scan_array_string(
            text, content_start, legacy_frame, encoding.stride, memo
        )
    n = len(text)
    quote = encoding.quote
    arity = encoding.arity
    stride = encoding.stride
    i = content_start
    while i < n:
        ch = text[i]
        if ord(ch) < 0x20:
            break
        if ch == "\\":
            run_start = i
            while i < n and text[i] == "\\":
                i += 1
            slashes = i - run_start
            if i >= n or ord(text[i]) < 0x20:
                break
            if text[i] == quote:
                if slashes < arity:
                    break
                inner_bytes = slashes - arity
                if inner_bytes % stride != 0:
                    break
                if (inner_bytes // stride) % 2 == 1:
                    i += 1
                    continue
                quote_pos = i
                return _ArrayString(
                    content_start, quote_pos - arity, quote_pos + 1
                ), True
            if (
                stride != arity + 1 and quote == '"' and text[i] == "'"
            ):
                i += 1
                continue
            if slashes % stride != 0:
                break
            if (slashes // stride) % 2 == 1:
                end = _serialized_json_escape_end(text, i, quote, n)
                if end is None:
                    break
                i = end
            continue
        if ch == quote:
            if arity == 0:
                return _ArrayString(content_start, i, i + 1), True
            break
        i += 1
    stop = min(i, n)
    return _ArrayString(content_start, stop, stop), False


def _skip_hspace_bounded(text: str, start: int, end: int) -> int:
    i = start
    while i < end and text[i] in " \t":
        i += 1
    return i


def _checked_array_auth_span(
    text: str, span: tuple[int, int]
) -> tuple[int, int] | None:
    if span[0] >= span[1]:
        return None
    content = text[span[0] : span[1]]
    if content == "***" or _is_correlation_token(content):
        return None
    if _is_pem_private_key_header_at(text, span[0]):
        return None
    return span


def _array_hspace_end(
    text: str, pos: int, end: int, escape_stride: int
) -> int | None:
    if pos >= end:
        return None
    if text[pos] in " \t":
        return pos + 1
    if text[pos] != "\\":
        return None
    run_end = pos
    while run_end < end and text[run_end] == "\\":
        run_end += 1
    if (
        run_end - pos == escape_stride
        and run_end < end
        and text[run_end] == "t"
    ):
        return run_end + 1
    return None


def _skip_array_hspace_bounded(
    text: str, start: int, end: int, escape_stride: int
) -> int:
    i = start
    while (next_pos := _array_hspace_end(text, i, end, escape_stride)) is not None:
        i = next_pos
    return i


def _array_whitespace_end(
    text: str, pos: int, end: int, escape_stride: int
) -> int | None:
    if (next_pos := _array_hspace_end(text, pos, end, escape_stride)) is not None:
        return next_pos
    if pos >= end or text[pos] != "\\":
        return None
    run_end = pos
    while run_end < end and text[run_end] == "\\":
        run_end += 1
    if (
        run_end - pos == escape_stride
        and run_end < end
        and text[run_end] in "nrt"
    ):
        return run_end + 1
    return None


def _skip_array_whitespace_bounded(
    text: str, start: int, end: int, escape_stride: int
) -> int:
    i = start
    while (next_pos := _array_whitespace_end(text, i, end, escape_stride)) is not None:
        i = next_pos
    return i


def _skip_array_hspace_back_bounded(
    text: str, at: int, floor: int, escape_stride: int
) -> int:
    i = at
    while i > floor:
        if text[i - 1] in " \t":
            i -= 1
            continue
        if text[i - 1] == "t":
            run_start = i - 1
            while run_start > floor and text[run_start - 1] == "\\":
                run_start -= 1
            if i - 1 - run_start == escape_stride:
                i = run_start
                continue
        break
    return i


def _bounded_legacy_scheme_end(
    bounded: str, trimmed: int, escape_stride: int
) -> int | None:
    match = _LEGACY_AUTH_SCHEME_RE.match(bounded, trimmed)
    if match is None:
        return None
    end = match.end()
    if _array_hspace_end(bounded, end, len(bounded), escape_stride) is not None:
        return end
    return None


def _bounded_known_scheme_end(
    bounded: str, trimmed: int, escape_stride: int
) -> int | None:
    for scheme in _AUTH_HEADER_SCHEMES_LOWER:
        scheme_end = trimmed + len(scheme)
        if (
            _starts_with_ascii_ci(bounded, trimmed, scheme)
            and _array_hspace_end(bounded, scheme_end, len(bounded), escape_stride)
            is not None
        ):
            return scheme_end
    return None


def _valid_bounded_cookie_pair(text: str, start: int, end: int) -> bool:
    eq = start
    while eq < end and text[eq] in _COOKIE_NAME_CHARS:
        eq += 1
    return eq > start and eq < end and text[eq] == "="


def _array_string_is_preserved(
    text: str, string: _ArrayString, escape_stride: int
) -> bool:
    content_start = string.content_start
    content_end = string.content_end
    content = text[content_start:content_end]
    if (
        not content
        or content.isspace()
        or _skip_array_whitespace_bounded(
            text, content_start, content_end, escape_stride
        )
        == content_end
        or content == "***"
        or _is_correlation_token(content)
        or _is_pem_private_key_header_at(text, content_start)
    ):
        return True
    trimmed = _skip_hspace_bounded(text, content_start, content_end)
    return trimmed > content_start and _is_pem_private_key_header_at(text, trimmed)


def _resolve_array_string_element(
    text: str,
    string: _ArrayString,
    lane: str,
    root: bool,
    escape_stride: int,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
) -> tuple[str, tuple[int, int] | None]:
    content_start = string.content_start
    content_end = string.content_end
    if _array_string_is_preserved(text, string, escape_stride):
        return ("preserved", None)
    trimmed = _skip_array_hspace_bounded(
        text, content_start, content_end, escape_stride
    )
    if lane == _ARRAY_LANE_COOKIE:
        if _valid_bounded_cookie_pair(text, trimmed, content_end):
            return ("masked", (content_start, content_end))
        return ("prose", None)
    if lane == _ARRAY_LANE_API_KEY:
        return ("masked", (content_start, content_end))
    if lane == _ARRAY_LANE_AUTH_BASIC:
        if not root:
            return ("masked", (content_start, content_end))
        bounded = text[:content_end]
        scheme_end = _bounded_legacy_scheme_end(bounded, trimmed, escape_stride)
        if scheme_end is None:
            return ("prose", None)
        cred_start = _skip_array_hspace_bounded(
            text, scheme_end, content_end, escape_stride
        )
        if cred_start >= content_end:
            return ("preserved", None)
        end = _anchor_prefix_end(
            text, cred_start, content_end, anchors, False, memo
        )
        if end is None:
            return ("preserved", None)
        if end < content_end:
            # A partial credential ends before the element ends: fail closed
            # over the whole remainder instead of leaving it for a prose
            # reentry the legacy array lane never schedules.
            return ("masked", (cred_start, content_end))
        span = _checked_array_auth_span(text, (cred_start, end))
        return ("masked", span) if span is not None else ("preserved", None)
    if lane == _ARRAY_LANE_AUTH_EXTENDED:
        if not root:
            return ("masked", (content_start, content_end))
        bounded = text[:content_end]
        scheme_end = _bounded_known_scheme_end(bounded, trimmed, escape_stride)
        if scheme_end is not None:
            cred_start = _skip_array_hspace_bounded(
                text, scheme_end, content_end, escape_stride
            )
            if cred_start >= content_end:
                return ("preserved", None)
            end = _anchor_prefix_end(
                text, cred_start, content_end, anchors, False, memo
            )
            if end is None:
                return ("preserved", None)
            span = _checked_array_auth_span(text, (cred_start, end))
            return ("masked", span) if span is not None else ("preserved", None)
        trimmed_end = _skip_array_hspace_back_bounded(
            text, content_end, trimmed, escape_stride
        )
        if trimmed < trimmed_end:
            token = _opaque_auth_token(text[:trimmed_end], trimmed)
            if token is not None and token[1] == trimmed_end:
                span = _checked_array_auth_span(text, token)
                return ("masked", span) if span is not None else ("preserved", None)
        return ("prose", None)
    # auth_strict
    if not root:
        return ("masked", (content_start, content_end))
    bounded = text[:content_end]
    scheme_end = _bounded_known_scheme_end(bounded, trimmed, escape_stride)
    if scheme_end is not None:
        cred_start = _skip_array_hspace_bounded(
            text, scheme_end, content_end, escape_stride
        )
        if cred_start >= content_end:
            return ("preserved", None)
        span = _checked_array_auth_span(text, (cred_start, content_end))
        return ("masked", span) if span is not None else ("preserved", None)
    span = _checked_array_auth_span(text, (content_start, content_end))
    return ("masked", span) if span is not None else ("preserved", None)


def _array_key_frame_depth(frame: tuple[str, str]) -> int:
    kind, _ = frame
    if kind in ("quoted", "wrapper_quoted"):
        return 0
    if kind == "escaped_quoted":
        return 1
    if kind == "double_escaped_quoted":
        return 2
    return 0


def _array_scan_bare_token(text: str, start: int) -> int:
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ",]}[{":
            break
        if ch == "\\":
            run_end = i
            while run_end < n and text[run_end] == "\\":
                run_end += 1
            if run_end < n and text[run_end] in "nrt":
                break
            i = run_end
            continue
        if _is_serialized_array_ws_at(text, i):
            break
        i += 1
    return max(i, start + 1)


def _is_bare_preserved_token(text: str, start: int, end: int) -> bool:
    token = text[start:end]
    if token == "***":
        return True
    if token in ("null", "true", "false", "None", "True", "False"):
        return True
    return _json_number_end(text, start) == end


def _array_emit_fail_closed_string(
    text: str,
    string: _ArrayString,
    edits: list[tuple[int, int]],
    containers: list[tuple[int, int]] | None,
    escape_stride: int,
    quoted_string: bool = True,
) -> bool:
    if _array_string_is_preserved(text, string, escape_stride):
        return False
    if string.content_start < string.content_end:
        span = (string.content_start, string.content_end)
        edits.append(span)
        if quoted_string and containers is not None:
            containers.append(span)
        return True
    return False


def _push_array_edit(
    edits: list[tuple[int, int]],
    containers: list[tuple[int, int]] | None,
    span: tuple[int, int],
    quoted_string: bool,
) -> None:
    if span[0] >= span[1]:
        return
    edits.append(span)
    if quoted_string and containers is not None:
        containers.append(span)


def _array_try_push(
    edits: list[tuple[int, int]] | None,
    containers: list[tuple[int, int]] | None,
    span: tuple[int, int],
    quoted_string: bool,
) -> None:
    if edits is not None:
        _push_array_edit(edits, containers, span, quoted_string)


def _array_try_fail_closed(
    text: str,
    string: _ArrayString,
    edits: list[tuple[int, int]] | None,
    containers: list[tuple[int, int]] | None,
    escape_stride: int,
    quoted_string: bool = True,
) -> bool:
    if edits is None:
        return False
    return _array_emit_fail_closed_string(
        text, string, edits, containers, escape_stride, quoted_string
    )


def _walk_serialized_array(
    text: str,
    bracket_pos: int,
    encoding: _ArrayEncoding,
    lane: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    edits: list[tuple[int, int]] | None,
    containers: list[tuple[int, int]] | None,
    stop_at_prose: bool,
):
    n = len(text)
    root: dict[str, object] = {"kind": "array", "phase": 0, "last_comma": None}
    nested: list[dict[str, object]] = []
    walked_nested = False
    closed_cleanly = False
    emitted_any = False
    has_prose_element = False
    i = _skip_serialized_array_ws(text, min(bracket_pos + 1, n))
    scan_end = n

    while True:
        i = _skip_serialized_array_ws(text, i)
        if i >= n:
            scan_end = n
            break
        frame = nested[-1] if nested else root
        if frame["kind"] == "array":
            if frame["phase"] == 0:
                if text[i] == "]":
                    if not nested:
                        scan_end = i + 1
                        closed_cleanly = True
                        break
                    nested.pop()
                    i += 1
                    continue
                if text[i] == "}":
                    scan_end = i
                    break
                opened = _array_string_opener_encoded(text, i, encoding)
                if opened is not None:
                    string_frame, open_len = opened
                    string, closed = _scan_array_string_encoded(
                        text,
                        i + open_len,
                        string_frame,
                        encoding,
                        memo,
                    )
                    if not closed:
                        if _array_try_fail_closed(
                            text, string, edits, containers, encoding.stride
                        ):
                            emitted_any = True
                        scan_end = string.content_end
                        break
                    after_ws = _skip_serialized_array_ws(text, string.closer_end)
                    if (
                        not nested
                        and frame["last_comma"] is not None
                        and after_ws < n
                        and text[after_ws] == ":"
                    ):
                        scan_end = int(frame["last_comma"])  # type: ignore[arg-type]
                        break
                    resolution, span = _resolve_array_string_element(
                        text,
                        string,
                        lane,
                        not nested,
                        encoding.stride,
                        anchors,
                        memo,
                    )
                    if resolution == "masked" and span is not None:
                        _array_try_push(edits, containers, span, True)
                        emitted_any = True
                    elif resolution == "prose":
                        has_prose_element = True
                        if stop_at_prose:
                            frame["phase"] = 1
                            i = string.closer_end
                            yield _ProseSpan(
                                string.content_start,
                                string.content_end,
                                encoding.arity + encoding.stride,
                                encoding.stride * 2,
                            )
                            continue
                    frame["phase"] = 1
                    i = string.closer_end
                    continue
                if text[i] in "{[":
                    frame["phase"] = 1
                    nested.append(
                        {
                            "kind": "object" if text[i] == "{" else "array",
                            "phase": 0,
                            "last_comma": None,
                        }
                    )
                    walked_nested = True
                    i += 1
                    continue
                token_start = i
                token_end = min(_array_scan_bare_token(text, token_start), n)
                if token_start < token_end and not _is_bare_preserved_token(
                    text, token_start, token_end
                ):
                    _array_try_push(
                        edits,
                        containers,
                        (token_start, token_end),
                        False,
                    )
                    emitted_any = True
                frame["phase"] = 1
                i = max(token_end, i + 1)
            else:
                if text[i] == ",":
                    frame["phase"] = 0
                    if not nested:
                        frame["last_comma"] = i
                    i += 1
                elif text[i] == "]":
                    if not nested:
                        scan_end = i + 1
                        closed_cleanly = True
                        break
                    nested.pop()
                    i += 1
                elif text[i] == "}":
                    scan_end = i
                    break
                else:
                    token_start = i
                    token_end = min(_array_scan_bare_token(text, token_start), n)
                    if not _is_bare_preserved_token(text, token_start, token_end):
                        _array_try_push(
                            edits,
                            containers,
                            (token_start, token_end),
                            False,
                        )
                        emitted_any = True
                    i = max(token_end, i + 1)
        else:
            phase = frame["phase"]
            if phase == 0:
                if text[i] == "}":
                    nested.pop()
                    i += 1
                    continue
                if text[i] == "]":
                    scan_end = i
                    break
                opened = _array_string_opener_encoded(text, i, encoding)
                if opened is not None:
                    string_frame, open_len = opened
                    string, closed = _scan_array_string_encoded(
                        text,
                        i + open_len,
                        string_frame,
                        encoding,
                        memo,
                    )
                    if not closed:
                        if _array_try_fail_closed(
                            text, string, edits, containers, encoding.stride, False
                        ):
                            emitted_any = True
                        scan_end = string.content_end
                        break
                    after = _skip_serialized_array_ws(text, string.closer_end)
                    if after < n and text[after] == ":":
                        frame["phase"] = 1
                    else:
                        if _array_try_fail_closed(
                            text, string, edits, containers, encoding.stride, False
                        ):
                            emitted_any = True
                        frame["phase"] = 3
                    i = string.closer_end
                else:
                    token_start = i
                    token_end = min(_array_scan_bare_token(text, token_start), n)
                    after = _skip_serialized_array_ws(text, token_end)
                    if after < n and text[after] == ":":
                        frame["phase"] = 1
                    else:
                        if token_start < token_end and not _is_bare_preserved_token(
                            text, token_start, token_end
                        ):
                            _array_try_push(
                                edits,
                                containers,
                                (token_start, token_end),
                                False,
                            )
                            emitted_any = True
                        frame["phase"] = 3
                    i = max(token_end, i + 1)
            elif phase == 1:
                if text[i] == ":":
                    frame["phase"] = 2
                    i += 1
                elif text[i] == "}":
                    nested.pop()
                    i += 1
                elif text[i] == "]":
                    scan_end = i
                    break
                else:
                    opened = _array_string_opener_encoded(text, i, encoding)
                    if opened is not None:
                        string_frame, open_len = opened
                        string, closed = _scan_array_string_encoded(
                            text,
                            i + open_len,
                            string_frame,
                            encoding,
                            memo,
                        )
                        if not closed:
                            if _array_try_fail_closed(
                                text, string, edits, containers, encoding.stride
                            ):
                                emitted_any = True
                            scan_end = string.content_end
                            break
                        if _array_try_fail_closed(
                            text, string, edits, containers, encoding.stride
                        ):
                            emitted_any = True
                        frame["phase"] = 3
                        i = string.closer_end
                    else:
                        token_start = i
                        token_end = min(_array_scan_bare_token(text, token_start), n)
                        if token_start < token_end and not _is_bare_preserved_token(
                            text, token_start, token_end
                        ):
                            _array_try_push(
                                edits,
                                containers,
                                (token_start, token_end),
                                False,
                            )
                            emitted_any = True
                        frame["phase"] = 3
                        i = max(token_end, i + 1)
            elif phase == 2:
                if text[i] == "]":
                    scan_end = i
                    break
                if text[i] == "}":
                    nested.pop()
                    i += 1
                    continue
                opened = _array_string_opener_encoded(text, i, encoding)
                if opened is not None:
                    string_frame, open_len = opened
                    string, closed = _scan_array_string_encoded(
                        text,
                        i + open_len,
                        string_frame,
                        encoding,
                        memo,
                    )
                    if not closed:
                        if _array_try_fail_closed(
                            text, string, edits, containers, encoding.stride
                        ):
                            emitted_any = True
                        scan_end = string.content_end
                        break
                    resolution, span = _resolve_array_string_element(
                        text, string, lane, False, encoding.stride, anchors, memo
                    )
                    if resolution == "masked" and span is not None:
                        _array_try_push(edits, containers, span, True)
                        emitted_any = True
                    elif resolution == "prose":
                        has_prose_element = True
                        if stop_at_prose:
                            frame["phase"] = 3
                            i = string.closer_end
                            yield _ProseSpan(
                                string.content_start,
                                string.content_end,
                                encoding.arity + encoding.stride,
                                encoding.stride * 2,
                            )
                            continue
                    frame["phase"] = 3
                    i = string.closer_end
                    continue
                if text[i] in "{[":
                    frame["phase"] = 3
                    nested.append(
                        {
                            "kind": "object" if text[i] == "{" else "array",
                            "phase": 0,
                            "last_comma": None,
                        }
                    )
                    walked_nested = True
                    i += 1
                    continue
                token_start = i
                token_end = min(_array_scan_bare_token(text, token_start), n)
                if token_start < token_end and not _is_bare_preserved_token(
                    text, token_start, token_end
                ):
                    _array_try_push(
                        edits,
                        containers,
                        (token_start, token_end),
                        False,
                    )
                    emitted_any = True
                frame["phase"] = 3
                i = max(token_end, i + 1)
            else:
                if text[i] == ",":
                    frame["phase"] = 0
                    i += 1
                elif text[i] == "}":
                    nested.pop()
                    i += 1
                elif text[i] == "]":
                    scan_end = i
                    break
                else:
                    opened = _array_string_opener_encoded(text, i, encoding)
                    if opened is not None:
                        string_frame, open_len = opened
                        string, closed = _scan_array_string_encoded(
                            text,
                            i + open_len,
                            string_frame,
                            encoding,
                            memo,
                        )
                        if not closed:
                            if _array_try_fail_closed(
                                text, string, edits, containers, encoding.stride
                            ):
                                emitted_any = True
                            scan_end = string.content_end
                            break
                        if _array_try_fail_closed(
                            text, string, edits, containers, encoding.stride
                        ):
                            emitted_any = True
                        i = string.closer_end
                    else:
                        token_start = i
                        token_end = min(_array_scan_bare_token(text, token_start), n)
                        if token_start < token_end and not _is_bare_preserved_token(
                            text, token_start, token_end
                        ):
                            _array_try_push(
                                edits,
                                containers,
                                (token_start, token_end),
                                False,
                            )
                            emitted_any = True
                        i = max(token_end, i + 1)

    return (
        _ArrayScanOutcome(
            scan_end=scan_end,
            emitted_any=emitted_any,
            has_prose_element=has_prose_element,
            had_collision=False,
            unclosed_nested_walk=walked_nested and not closed_cleanly,
        ),
        walked_nested and closed_cleanly,
    )


def _scan_serialized_array_elements_encoded(
    text: str,
    bracket_pos: int,
    encoding: _ArrayEncoding,
    lane: str,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    edits: list[tuple[int, int]],
    containers: list[tuple[int, int]] | None = None,
) -> tuple[_ArrayScanOutcome, bool]:
    walk = _walk_serialized_array(
        text,
        bracket_pos,
        encoding,
        lane,
        anchors,
        memo,
        edits,
        containers,
        False,
    )
    try:
        while True:
            next(walk)
    except StopIteration as done:
        return done.value


class _ArrayProseCursor:
    """Lazy cursor over one scanned array's prose elements."""

    __slots__ = ("_walk",)

    def __init__(
        self,
        text: str,
        bracket_pos: int,
        encoding: _ArrayEncoding,
        lane: str,
        anchors: _PreservedAnchors,
    ) -> None:
        self._walk = _walk_serialized_array(
            text,
            bracket_pos,
            encoding,
            lane,
            anchors,
            _AnchorScanMemo(),
            None,
            None,
            True,
        )

    def next(self) -> _ProseSpan | None:
        try:
            return next(self._walk)
        except StopIteration:
            return None


class _OrderedSpanStream:
    """One lane's deep-array spans in start order. Spans after a prose element
    wait until that element's content ends so child arrays scanned inside the
    prose are flattened between the parent's surrounding spans."""

    __slots__ = ("_spans", "_deferred", "_scratch")

    def __init__(self) -> None:
        self._spans: list[tuple[int, int]] = []
        self._deferred: list[tuple[int, tuple[int, int]]] = []
        self._scratch: list[tuple[int, tuple[int, int]]] = []

    def emit_scan(
        self,
        spans: list[tuple[int, int]],
        next_prose: Callable[[], _ProseSpan | None],
    ) -> None:
        if not spans:
            return
        first = next_prose()
        if first is None:
            self._spans.extend(spans)
            return
        first_release = first.content_end
        split = 0
        while split < len(spans) and spans[split][0] < first_release:
            split += 1
        self._spans.extend(spans[:split])
        if split == len(spans):
            return
        release_at = first_release
        following = next_prose()
        self._scratch.clear()
        for span in spans[split:]:
            while following is not None and following.content_end <= span[0]:
                release_at = following.content_end
                following = next_prose()
            self._scratch.append((release_at, span))
        while self._scratch:
            self._deferred.append(self._scratch.pop())

    def flush_before(self, pos: int) -> None:
        while self._deferred and self._deferred[-1][0] <= pos:
            _release_at, span = self._deferred.pop()
            self._spans.append(span)

    def finish(self) -> list[tuple[int, int]]:
        while self._deferred:
            _release_at, span = self._deferred.pop()
            self._spans.append(span)
        return self._spans


def _merge_slot_spans(
    scalar_edits: list[tuple[int, int]],
    slot_edits: list[list[tuple[int, int]]],
    deep_edits: list[tuple[int, int]],
) -> list[tuple[int, int]]:
    lists = [scalar_edits] + slot_edits + [deep_edits]
    non_empty = [spans for spans in lists if spans]
    if not non_empty:
        return []
    if len(non_empty) == 1:
        return non_empty[0]
    return _merge_overlapping_spans(*non_empty)


def _intersect_sorted_exact_subset(
    edits: list[tuple[int, int]], containers: list[tuple[int, int]]
) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    edit_index = 0
    for container in containers:
        while edit_index < len(edits) and edits[edit_index] < container:
            edit_index += 1
        if edit_index < len(edits) and edits[edit_index] == container:
            out.append(container)
    return out


class _SerializedArrayDriver:
    """One lane's serialized-array lifecycle: watermark slots, scalar/deep
    span buffers, lazy prose contexts, pre-bounded scalar memos, and the final
    linear merge."""

    def __init__(
        self,
        array_lane: str,
        anchors: _PreservedAnchors,
        collect_containers: bool = False,
    ) -> None:
        self.array_lane = array_lane
        self.anchors = anchors
        self.collect_containers = collect_containers
        self.reentry = array_lane in _ARRAY_REENTRY_LANES
        self.watermark = _ArrayScanWatermark()
        self.scalar_edits: list[tuple[int, int]] = []
        self.direct_edits: list[tuple[int, int]] = []
        self.slot_edits: list[list[tuple[int, int]]] = [[] for _ in range(6)]
        self.deep_stream = _OrderedSpanStream()
        self.scalar_containers: list[tuple[int, int]] = []
        self.slot_containers: list[list[tuple[int, int]]] = [[] for _ in range(6)]
        self.deep_container_stream = _OrderedSpanStream()
        self.root_prose: _AuthArrayProseContext | None = None
        self.nested_prose: list[_AuthArrayProseContext] = []
        self.memo = _AnchorScanMemo()
        self.prose_memo = _AnchorScanMemo()
        self.prose_bound_end: int | None = None
        self.clamp_memo = _AnchorScanMemo()

    def flush_before(self, pos: int) -> None:
        self.deep_stream.flush_before(pos)
        if self.collect_containers:
            self.deep_container_stream.flush_before(pos)

    def step_prose(self, pos: int) -> _ProseLookup:
        lookup, self.root_prose = _active_prose_at(
            pos,
            self.root_prose,
            self.nested_prose,
            self.array_lane != _ARRAY_LANE_AUTH_BASIC,
        )
        return lookup

    def scalar_input(
        self, text: str, span: _ProseSpan | None
    ) -> tuple[str, _AnchorScanMemo]:
        if span is not None:
            if self.prose_bound_end != span.content_end:
                self.prose_memo = _AnchorScanMemo()
                self.prose_bound_end = span.content_end
            return text[: span.content_end], self.prose_memo
        return text, self.memo

    def encoded_deep_shape(self, text: str, at: int) -> tuple[int, int] | None:
        return _encoded_deep_array_shape(text, at, self.memo)

    def clamp_encoded_frame_end(
        self, text: str, start: int, field_start: int
    ) -> int | None:
        return _cookie_encoded_frame_content_end(
            text, start, field_start, self.clamp_memo
        )

    def push_scalar(self, span: tuple[int, int]) -> None:
        if self.reentry:
            self.scalar_edits.append(span)
        else:
            self.direct_edits.append(span)

    def push_cookie_container(
        self, span: tuple[int, int], quoted: bool
    ) -> None:
        self.scalar_edits.append(span)
        if self.collect_containers and quoted:
            self.scalar_containers.append(span)

    def next_cursor(
        self,
        outcome: _ArrayScanOutcome,
        bracket_pos: int,
        visit_unclosed_nested: bool,
    ) -> int:
        if self.reentry:
            if outcome.had_collision:
                return outcome.scan_end
            if outcome.has_prose_element or (
                self.array_lane != _ARRAY_LANE_AUTH_BASIC
                and outcome.unclosed_nested_walk
                and visit_unclosed_nested
            ):
                return bracket_pos + 1
            return outcome.scan_end
        return max(outcome.scan_end, bracket_pos + 1)

    def legacy_array(
        self,
        text: str,
        bracket_pos: int,
        key_frame: tuple[str, str],
    ) -> _ArrayScanOutcome:
        slot = _array_key_slot(key_frame)
        entry = self.watermark.slots[slot]
        if bracket_pos >= entry.seen_until:
            encoding = _array_encoding_from_legacy(text, bracket_pos, key_frame)
            outcome, closed_nested_walk = _scan_serialized_array_elements_encoded(
                text,
                bracket_pos,
                encoding,
                self.array_lane,
                self.anchors,
                self.memo,
                self.slot_edits[slot] if self.reentry else self.direct_edits,
                self.slot_containers[slot]
                if self.reentry and self.collect_containers
                else None,
            )
            if self.reentry and outcome.has_prose_element:
                cursor = _ArrayProseCursor(
                    text,
                    bracket_pos,
                    encoding,
                    self.array_lane,
                    self.anchors,
                )
                self._push_prose_context(
                    _AuthArrayProseContext(
                        outcome.scan_end, cursor, outcome.unclosed_nested_walk
                    )
                )
            self.watermark.slots[slot] = _ArrayWatermarkSlot(
                outcome.scan_end, closed_nested_walk
            )
            return outcome
        if entry.closed_nested_walk:
            return _ArrayScanOutcome(bracket_pos + 1, False, False, False)
        (self.scalar_edits if self.reentry else self.direct_edits).append(
            (bracket_pos, entry.seen_until)
        )
        return _ArrayScanOutcome(entry.seen_until, True, False, True)

    def deep_array(
        self,
        text: str,
        bracket_pos: int,
        encoding: _ArrayEncoding,
    ) -> _ArrayScanOutcome:
        entry = self.watermark.deep_slot(encoding)
        if bracket_pos >= entry.seen_until:
            if self.reentry:
                scan_edits: list[tuple[int, int]] = []
                scan_containers: list[tuple[int, int]] = []
                outcome, closed_nested_walk = _scan_serialized_array_elements_encoded(
                    text,
                    bracket_pos,
                    encoding,
                    self.array_lane,
                    self.anchors,
                    self.memo,
                    scan_edits,
                    scan_containers if self.collect_containers else None,
                )
                if scan_edits and outcome.has_prose_element:
                    order_cursor = _ArrayProseCursor(
                        text,
                        bracket_pos,
                        encoding,
                        self.array_lane,
                        self.anchors,
                    )
                    self.deep_stream.emit_scan(scan_edits, order_cursor.next)
                else:
                    self.deep_stream.emit_scan(scan_edits, lambda: None)
                if self.collect_containers:
                    if scan_containers and outcome.has_prose_element:
                        order_cursor = _ArrayProseCursor(
                            text,
                            bracket_pos,
                            encoding,
                            self.array_lane,
                            self.anchors,
                        )
                        self.deep_container_stream.emit_scan(
                            scan_containers, order_cursor.next
                        )
                    else:
                        self.deep_container_stream.emit_scan(
                            scan_containers, lambda: None
                        )
                if outcome.has_prose_element:
                    cursor = _ArrayProseCursor(
                        text,
                        bracket_pos,
                        encoding,
                        self.array_lane,
                        self.anchors,
                    )
                    self._push_prose_context(
                        _AuthArrayProseContext(
                            outcome.scan_end,
                            cursor,
                            outcome.unclosed_nested_walk,
                        )
                    )
            else:
                outcome, closed_nested_walk = _scan_serialized_array_elements_encoded(
                    text,
                    bracket_pos,
                    encoding,
                    self.array_lane,
                    self.anchors,
                    self.memo,
                    self.direct_edits,
                    None,
                )
            if outcome.emitted_any:
                self.watermark.set_deep_slot(
                    encoding,
                    _ArrayWatermarkSlot(outcome.scan_end, closed_nested_walk),
                )
            return outcome
        if entry.closed_nested_walk:
            return _ArrayScanOutcome(bracket_pos + 1, False, False, False)
        (self.scalar_edits if self.reentry else self.direct_edits).append(
            (bracket_pos, entry.seen_until)
        )
        return _ArrayScanOutcome(entry.seen_until, True, False, True)

    def _push_prose_context(self, context: _AuthArrayProseContext) -> None:
        self.root_prose = _push_prose_context(
            self.root_prose, self.nested_prose, context
        )

    def finish(
        self,
        text: str,
        containers: list[tuple[int, int]] | None = None,
    ) -> list[tuple[int, int]]:
        if self.reentry:
            merged = _merge_slot_spans(
                self.scalar_edits, self.slot_edits, self.deep_stream.finish()
            )
            edits = _except_correlation_tokens(text, merged)
        else:
            edits = _except_correlation_tokens(text, self.direct_edits)
        if containers is not None:
            merged_containers = _merge_slot_spans(
                self.scalar_containers,
                self.slot_containers,
                self.deep_container_stream.finish(),
            )
            merged_containers = _except_correlation_tokens(text, merged_containers)
            containers.extend(
                _intersect_sorted_exact_subset(edits, merged_containers)
            )
        return edits


def _cookie_headers_edits_into(
    text: str,
    containers: list[tuple[int, int]] | None = None,
) -> list[tuple[int, int]]:
    """The `cookie_headers` pass edits, additionally recording quoted/wrapper
    container spans in `containers` when supplied. Mirrors the Rust
    `mask_cookie_headers_edits_into` array watermark, constant-width linear
    scalar/slot/deep merge, and exact-subset container synchronization."""
    n = len(text)
    collect_containers = containers is not None
    driver = _SerializedArrayDriver(
        _ARRAY_LANE_COOKIE, _ANCHORS_NONE, collect_containers
    )
    cursor = 0
    search_pos = 0
    while True:
        colon = text.find(":", search_pos)
        if colon == -1:
            break
        search_pos = colon + 1
        if colon < cursor:
            continue
        driver.flush_before(colon)
        lookup = driver.step_prose(colon)
        if lookup.jump is not None:
            cursor = lookup.jump
            continue
        active_prose = lookup.span

        after_colon = _skip_hspace(text, colon + 1)
        if after_colon < n and text[after_colon] == "[":
            key = _serialized_array_key_before(
                _COOKIE_HEADER_NAMES, text, colon, cursor
            )
            if key is not None and _header_left_boundary_ok(text, key[0]):
                _array_name_start, key_frame = key
                bracket_pos = after_colon
                outcome = driver.legacy_array(text, bracket_pos, key_frame)
                cursor = driver.next_cursor(outcome, bracket_pos, True)
                continue
            expected = (
                (active_prose.embedded_arity, active_prose.embedded_stride)
                if active_prose is not None and active_prose.embedded_arity >= 3
                else driver.encoded_deep_shape(text, colon)
            )
            deep_key = (
                _serialized_array_key_with_arity_before(
                    _COOKIE_HEADER_NAMES, text, colon, cursor, expected[0], expected[1]
                )
                if expected is not None
                else None
            )
            if deep_key is not None and _header_left_boundary_ok(text, deep_key[0]):
                _array_name_start, encoding = deep_key
                bracket_pos = after_colon
                outcome = driver.deep_array(text, bracket_pos, encoding)
                cursor = driver.next_cursor(
                    outcome, bracket_pos, outcome.emitted_any
                )
                continue
        if lookup.skip_scalar:
            continue

        before_colon = colon
        while before_colon > cursor and text[before_colon - 1] in (" ", "\t"):
            before_colon -= 1

        before_quote = _quote_frame_before(text, before_colon, cursor)
        name_end = before_colon if before_quote is None else before_colon - before_quote[1]
        key_had_closing_quote = before_quote is not None

        name_start: int | None = None
        for name in _COOKIE_HEADER_NAMES:
            if name_end >= len(name):
                cand = name_end - len(name)
                if (
                    cand >= cursor
                    and text[cand:name_end].isascii()
                    and text[cand:name_end].lower() == name
                ):
                    name_start = cand
                    break
        if name_start is None:
            continue

        if name_start > 0:
            prev = text[name_start - 1]
            if prev in _ASCII_WORD_CHARS or prev == "-":
                if prev not in ("n", "r", "t"):
                    continue
                bs = 0
                j = name_start - 1
                while j > 0 and text[j - 1] == "\\":
                    bs += 1
                    j -= 1
                if bs % 2 == 0:
                    continue

        frame_quote = ""
        scan_text, scan_memo = driver.scalar_input(text, active_prose)
        scan_n = len(scan_text)
        after_colon = _skip_hspace(scan_text, colon + 1)
        wrapper_frame = (
            None
            if key_had_closing_quote
            else _cookie_outer_wrapper_frame(scan_text, name_start)
        )
        frame_kind, frame_quote, value_start = _cookie_value_frame_after_colon(
            scan_text, after_colon, wrapper_frame
        )
        guard_start = value_start
        if frame_kind == "wrapper":
            guard_start += _cookie_wrapper_inner_quote_len(
                scan_text, value_start, frame_quote
            )

        # RFC 6265 leading `<cookie-name>=` false-positive guard.
        eq = guard_start
        while eq < scan_n and scan_text[eq] in _COOKIE_NAME_CHARS:
            eq += 1
        if eq == guard_start or eq >= scan_n or scan_text[eq] != "=":
            continue

        value_end = _cookie_value_end(scan_text, eq + 1, frame_kind, frame_quote, scan_memo)
        if active_prose is not None:
            value_end = min(value_end, active_prose.content_end)
        encoded_end = driver.clamp_encoded_frame_end(text, eq + 1, name_start)
        if encoded_end is not None:
            value_end = min(value_end, encoded_end)
        if value_end > value_start:
            driver.push_cookie_container((value_start, value_end), frame_kind != "bare")
            cursor = value_end
            search_pos = value_end
        else:
            cursor = max(cursor, value_end)

    return driver.finish(text, containers)


def _cookie_headers_mask(text: str) -> str:
    """The `cookie_headers` pass: strictly linear, colon-driven scan matching
    `Set-Cookie` and `Cookie` headers (ASCII case-insensitive), preserving
    the frame verbatim and masking the entire RFC 6265 cookie value to `***`."""
    return _splice_spans(text, _cookie_headers_edits_into(text))

#: The public call's round budget: the number of whole-chain rounds
#: ``reference_scrub_log_text`` may run (``src/scrub_impl.rs``'s
#: ``MAX_SCRUB_ROUNDS``).
MAX_SCRUB_ROUNDS = 32

#: The fail-closed value ``reference_scrub_log_text`` returns when the round
#: budget is exhausted while the text is still changing (``src/scrub_impl.rs``'s
#: ``FAIL_CLOSED_SCRUB``).
FAIL_CLOSED_SCRUB = "***"


def reference_scrub_log_text(
    text: str, rules: str | Sequence[str] | None = None
) -> str:
    """The scrub oracle: the bounded fixed point of the grammar.

    One round is ``reference_scrub_log_text_once``. A round's replacements
    can arm a later round's anchor (a param mask deleting the ``/`` that
    capped a userinfo password run; the conninfo quoted alternative leaving a
    tail the unquoted alternative consumes), so this runs whole-chain rounds
    until a round leaves the value unchanged, at most ``MAX_SCRUB_ROUNDS``
    of them, then fails closed to ``FAIL_CLOSED_SCRUB``. The live
    implementation's userinfo-only one-round fast paths are pure
    optimizations of the same result, so the oracle does not mirror them.
    """
    current = text
    for _ in range(MAX_SCRUB_ROUNDS):
        next_text = reference_scrub_log_text_once(current, rules)
        if next_text == current:
            return next_text
        current = next_text
    return FAIL_CLOSED_SCRUB


def reference_scrub_log_text_once(
    text: str, rules: str | Sequence[str] | None = None
) -> str:
    """One whole-chain round: the grammar applied per rule selection.

    ``rules is None`` runs ``LOG_RULES_DEFAULT``; a list/tuple selects a
    sub-chain (deduped; caller order is irrelevant because the passes below
    are spelled in the chain's canonical order — the same contract tors
    spells); ``[]`` is the identity. Both combined passes run ONCE regardless
    of which of their names are selected: the userinfo pass first and in
    widest mode (``uri_userinfo_full`` when selected, subsuming
    ``uri_userinfo``), then the auth-header pass (``auth_headers_strict``
    subsumes ``auth_headers_extended`` and pairs with ``auth_headers`` as a
    legacy complement outside strict-owned frames, while ``bare_bearer`` and
    ``bare_bearer_strict`` stay independent overlap-union lanes at its
    canonical slot before ``cookie_headers``/``jwt_tokens``), matching the
    live chain's combined passes. The conninfo credential pass runs ONCE
    even when several of its names are selected: the pattern each ``=``
    position answers to is the combined alternation of the SELECTED
    anchor/key-set pairs — the query anchor matches the widest selected key
    set (the extended set is a superset of the shared six), the lookbehind
    always the shared six — the live chain's combined leftmost-first scan,
    never sequential per-anchor substitutions. The secret pass is ONE scan
    over the union of `secret_tokens` (the high-precision grammar set) and
    `pem_key_truncated`. The auth-header pass pairs its pinned framed pattern
    with the bare arm's value guards (`_bare_scheme_value`), preserves the
    anchors owned by the selected companion lanes (and every valid PEM
    private-key header), `bare_bearer` adds its token-shape arm
    (`_bare_bearer_value`), and `cookie_headers` runs its linear colon-driven
    reference scanner (`_cookie_headers_mask`).

    This is one round, not the public contract: the live
    ``reference_scrub_log_text`` repeats it to the bounded fixed point.
    """
    if isinstance(rules, str):
        if rules == "default":
            selected = frozenset(LOG_RULES_DEFAULT)
        elif rules == "all":
            selected = frozenset(LOG_RULES_ALL)
        else:
            raise ValueError(f"unknown rules preset {rules!r}")
    else:
        selected = frozenset(LOG_RULES_DEFAULT if rules is None else rules)
    # The userinfo pass runs FIRST and in widest mode: `uri_userinfo_full`
    # subsumes both sibling modes, so a selection naming it runs the full
    # scanner once (widest mode wins), never a second mask. Without it, the
    # password and passwordless scanners share one fused pass when both are
    # selected.
    if "uri_userinfo_full" in selected:
        text = _uri_userinfo_full_mask(text)
    elif "uri_userinfo" in selected and "uri_userinfo_passwordless" in selected:
        text = _uri_userinfo_with_passwordless_mask(text)
    elif "uri_userinfo" in selected:
        text = _uri_userinfo_mask(text)
    elif "uri_userinfo_passwordless" in selected:
        text = _uri_userinfo_passwordless_mask(text)
    if "pg_detail_lines" in selected:
        text = _PG_DETAIL_RE.sub("", text)
        text = _PG_DETAIL_ESCAPED_RE.sub("", text)
    # One auth-header pass: strict subsumption with the legacy complement and
    # independent bare-Bearer lanes. The opt-in names are appended last in the
    # published tuple but their passes share `auth_headers`' slot, which is why
    # this dispatch is spelled in application order rather than name order.
    if (
        "auth_headers" in selected
        or "bare_bearer" in selected
        or "bare_bearer_strict" in selected
        or "auth_headers_extended" in selected
        or "auth_headers_strict" in selected
    ):
        text = _auth_bearer_mask(
            text,
            auth_headers="auth_headers" in selected,
            bare_bearer="bare_bearer" in selected,
            bare_bearer_strict="bare_bearer_strict" in selected,
            auth_headers_extended="auth_headers_extended" in selected,
            auth_headers_strict="auth_headers_strict" in selected,
            cookie_headers="cookie_headers" in selected,
            oauth_tokens="oauth_tokens" in selected,
            api_key_headers="api_key_headers" in selected,
        )
    if "cookie_headers" in selected:
        text = _cookie_headers_mask(text)
    # `api_key_headers` is its own pass at this slot, never an auth-family
    # lane: a cookie value masks whole first, and a `Cookie: sid=1;
    # x-api-key=secret` line therefore never gets rescanned inside the family
    # union.
    if "api_key_headers" in selected:
        api_key_anchors = _PreservedAnchors(
            cookie="cookie_headers" in selected,
            oauth="oauth_tokens" in selected,
            api_key=True,
            auth_strict="auth_headers_strict" in selected,
            auth_extended="auth_headers_extended" in selected,
            auth_legacy="auth_headers" in selected,
        )
        text = _api_key_headers_mask(text, api_key_anchors)
    if "oauth_tokens" in selected:
        oauth_anchors = _PreservedAnchors(
            cookie="cookie_headers" in selected,
            oauth=True,
            api_key="api_key_headers" in selected,
            auth_strict="auth_headers_strict" in selected,
            auth_extended="auth_headers_extended" in selected,
            auth_legacy="auth_headers" in selected,
        )
        text = _oauth_tokens_mask(text, oauth_anchors)
    if "jwt_tokens" in selected:
        text = _JWT_RE.sub("***", text)
    if "presigned_url_sigs" in selected:
        text = _PRESIGNED_SIG_RE.sub(_mask_presigned_value, text)
    if selected & {
        "uri_query_creds",
        "uri_query_creds_extended",
        "uri_query_creds_bare",
        "libpq_conninfo_creds",
    }:
        # The four names' anchor grammars and key sets are ONE pass: the
        # combined pattern of the selected pairs, never sequential
        # substitutions. The query anchor uses the WIDEST selected key set
        # (bare > extended > shared); the lookbehind always the shared six.
        query_bare = "uri_query_creds_bare" in selected
        query_extended = "uri_query_creds_extended" in selected
        query_shared = "uri_query_creds" in selected
        lookbehind = "libpq_conninfo_creds" in selected
        api_key_owned = "api_key_headers" in selected
        api_key_anchors = _PreservedAnchors(
            cookie="cookie_headers" in selected,
            oauth="oauth_tokens" in selected,
            api_key=True,
            auth_strict="auth_headers_strict" in selected,
            auth_extended="auth_headers_extended" in selected,
            auth_legacy=False,
        )
        if query_bare and lookbehind:
            pattern = _URI_BARE_AND_LIBPQ_CRED_EXTENDED_RE
        elif query_bare:
            pattern = _URI_QUERY_ANCHOR_CRED_EXTENDED_BARE_RE
        elif query_extended and lookbehind:
            pattern = _URI_QUERY_AND_LIBPQ_CRED_EXTENDED_RE
        elif query_extended:
            pattern = _URI_QUERY_ANCHOR_CRED_EXTENDED_RE
        elif query_shared and lookbehind:
            pattern = _URI_PARAM_CRED_RE
        elif query_shared:
            pattern = _URI_QUERY_ANCHOR_CRED_RE
        else:
            pattern = _LIBPQ_KEYWORD_ANCHOR_CRED_RE
        edits: list[tuple[int, int]] = []
        cursor = 0
        open_quotes = _ConninfoOpenQuotes()
        memo = _AnchorScanMemo()
        while cursor < len(text):
            match = pattern.search(text, cursor)
            if match is None:
                break
            value_start = match.start(2)
            if api_key_owned and text[match.start(1)] in "?&":
                name_start = match.start(1) + 1
                eq = text.rfind("=", name_start, value_start)
                name_end = eq
                while name_end > name_start and text[name_end - 1] in " \t":
                    name_end -= 1
                if (
                    eq >= name_start
                    and _ascii_lower(text[name_start:name_end]) == "api_key"
                ):
                    outcome, owned_end, _owner_span = _api_key_owner_outcome(
                        text, name_start, eq, api_key_anchors, memo
                    )
                    if outcome != "unowned":
                        cursor = max(owned_end, value_start, cursor + 1)
                        continue
            kind, end = _conninfo_credential_value(
                text, value_start, open_quotes, memo
            )
            if kind == "mask":
                edits.append((value_start, end))
                cursor = max(end, value_start + 1)
            elif kind == "preserve":
                cursor = max(end, value_start + 1)
            else:
                cursor = max(value_start, cursor + 1)
        text = _splice_spans(text, edits)
    if "secret_tokens" in selected or "pem_key_truncated" in selected:
        # One unified scan over the selected union.
        text = _secret_tokens_mask(
            text,
            defaults="secret_tokens" in selected,
            truncated="pem_key_truncated" in selected,
        )
    return text


# --- the secret_tokens rule's oracle ------------------------------------------------
#
# A hand-rolled pure-Python transcription of src/secret_impl.rs's
# secret-token grammars (the same oracle discipline as
# reference_find_unescaped: an independent spelling, never a call into the
# crate). The scanner walks CHAR space, not bytes: every class the grammars
# and the boundary rule consult is ASCII-only, so a codepoint walk sees
# exactly the class memberships the byte walk sees (a multi-byte char's
# continuation bytes sit outside every ASCII class on both sides, and every
# ASCII byte is its own codepoint). The rule is one whole pass, applied
# LAST in the chain (after the conninfo pass), each span spliced to `***`.
#
# The vendor rows are one table, the same shape the Rust scanners consume
# from `pii_impl::KeyGrammar`: a head plus a tail spec (`run` = a maximal
# class run with a minimum, `split` = an exact-width part, a delimiter,
# then a maximal part with a minimum, `guarded` = a maximal run with a
# minimum plus the urlsafe guard below, and an optional legacy width past
# which the guard does not apply). The bespoke arms below the table are
# the grammars that need their own shape (Slack's section grammar, the
# `gh?_` base62 lanes, the opt-in bare 40-hex class, and the fused PEM
# span).

_SECRET_VENDOR_ROWS: tuple[tuple[str, tuple[object, ...], bool], ...] = (
    ("github_pat_", ("run", "key", 22), True),
    ("glagent-", ("run", "key", 20), True),
    ("glsoat-", ("run", "key", 20), True),
    ("glffct-", ("run", "key", 20), True),
    ("glpat-", ("run", "key", 20), True),
    ("glrtr-", ("run", "key", 20), True),
    ("glcbt-", ("run", "key", 20), True),
    ("glptt-", ("run", "key", 20), True),
    ("glimt-", ("run", "key", 20), True),
    ("gloas-", ("run", "key", 20), True),
    ("glft-", ("run", "key", 20), True),
    ("gldt-", ("run", "key", 20), True),
    ("glrt-", ("run", "key", 20), True),
    ("glwt-", ("run", "key", 20), True),
    ("gsk_", ("run", "alnum", 20), True),
    ("sk-svcacct-", ("run", "key", 20), True),
    ("sk-proj-", ("run", "key", 20), True),
    ("sk_live_", ("run", "alnum", 24), True),
    ("sk_test_", ("run", "alnum", 24), True),
    ("sk-ant-", ("run", "key", 20), True),
    ("sk-", ("run", "key", 20), False),
    ("pypi-AgE", ("run", "key", 50), True),
    ("pk_live_", ("run", "alnum", 24), True),
    ("pk_test_", ("run", "alnum", 24), True),
    ("pat", ("split", 14, ".", 64, "alnum", "hex"), True),
    ("AccountKey=", ("run", "whsk", 40), True),
    ("AIza", ("run", "key", 35), True),
    ("AKIA", ("run", "aws", 16), True),
    ("ASIA", ("run", "aws", 16), True),
    ("azxdev_", ("run", "key", 20), True),
    ("ak-", ("run", "key", 20), False),
    ("fw-", ("run", "key", 20), False),
    ("fw_", ("run", "key", 20), True),
    ("whsec_", ("run", "whsec", 24), True),
    ("whsk_", ("run", "whsk", 24), True),
    ("wk-", ("run", "key", 20), False),
    ("wd-", ("run", "key", 43), False),
    ("w-", ("guarded", "key", 32, 43), False),
    ("wa-", ("guarded", "key", 32, None), False),
    ("cn-", ("split", 12, ".", 43, "key", "key"), False),
    ("cn-", ("run", "key", 20), False),
    ("xai-", ("run", "key", 20), False),
    ("ya29.", ("run", "key", 20), True),
    ("npm_", ("run", "alnum", 36), True),
    ("hf_", ("run", "alnum", 20), True),
    ("SG.", ("split", 22, ".", 43, "key", "key"), True),
    ("rk_live_", ("run", "alnum", 24), True),
    ("rk_test_", ("run", "alnum", 24), True),
    ("_gitlab_session=", ("run", "whsk", 40), True),
)

def _secret_class(name: str) -> frozenset[str]:
    """The class a vendor row's tail spec names (module constants, resolved
    at call time)."""
    match name:
        case "alnum":
            return _SECRET_B62
        case "aws":
            return _SECRET_AWS_TAIL
        case "hex":
            return _SECRET_HEX
        case "key":
            return _SECRET_KEY_TAIL
        case "whsec":
            return _SECRET_B62 | set("+/=_-")
        case "whsk":
            return _SECRET_B62 | set("+/=")
        case other:
            raise AssertionError(f"unknown secret class {other!r}")


def _secret_run_end(s: str, at: int, alphabet: frozenset[str]) -> int:
    """A maximal class run at ``at``, cut at a PEM BEGIN head: no
    non-PEM tail may consume one, or the block's header never anchors and
    its body is emitted verbatim."""
    end = at
    while end < len(s) and s[end] in alphabet:
        if s[end] == "-" and _secret_pem_begin_head_at(s, end):
            break
        end += 1
    return end


def _secret_is_canonical_uuid(tail: str) -> bool:
    """A canonical `8-4-4-4-12` ASCII-hex UUID of its own, case-insensitive:
    the shape `pii_impl::is_canonical_uuid` accepts on a bare tail."""
    if len(tail) != 36:
        return False
    return all(
        ch == "-" if i in (8, 13, 18, 23) else ch in _SECRET_HEX
        for i, ch in enumerate(tail)
    )


def _secret_is_urlsafe_token_tail(tail: str) -> bool:
    """The urlsafe guard on a maximal key-charset tail, the twin of
    `pii_impl::is_urlsafe_token_tail`: a random-bearing credential, not a
    slug, hex digest, UUID, Title-Case heading, or CamelCase name. The UUID
    shape check is fixed-width; the other conditions read one pass."""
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
        all_hex = all_hex and ch in _SECRET_HEX
        has_digit = has_digit or ch in _SECRET_DIGITS
        upper = ch in _SECRET_UPPER
        has_upper_pair = has_upper_pair or (prev_upper and upper)
        prev_upper = upper
        if ch in _SECRET_LOWER:
            seg_lower = True
        elif upper and not seg_first:
            seg_inner_upper = True
        seg_first = False
    mixed_segment = mixed_segment or (seg_lower and seg_inner_upper)
    return (
        not all_hex
        and not _secret_is_canonical_uuid(tail)
        and mixed_segment
        and (has_digit or has_upper_pair)
    )


def _secret_row_match_end(s: str, at: int, spec: tuple[object, ...]) -> int | None:
    """One vendor row's tail end at ``at``, or None."""
    if spec[0] == "run":
        _, cls, minimum = spec
        end = _secret_run_end(s, at, _secret_class(cls))  # type: ignore[arg-type]
        return end if end - at >= minimum else None  # type: ignore[operator]
    if spec[0] == "guarded":
        _, cls, minimum, unconditional = spec
        end = _secret_run_end(s, at, _secret_class(cls))  # type: ignore[arg-type]
        width = end - at
        if width < minimum:  # type: ignore[operator]
            return None
        if unconditional is not None and width >= unconditional:  # type: ignore[operator]
            return end
        return end if _secret_is_urlsafe_token_tail(s[at:end]) else None
    _, width, delim, minimum, first, second = spec
    j = _secret_run_end(s, at, _secret_class(first))  # type: ignore[arg-type]
    if j - at != width or j >= len(s) or s[j] != delim:
        return None
    start = j + 1
    k = _secret_run_end(s, start, _secret_class(second))  # type: ignore[arg-type]
    return k if k - start >= minimum else None  # type: ignore[operator]


def _secret_match_end_at(
    s: str,
    i: int,
    *,
    boundary: str,
    defaults: bool,
    legacy: bool,
    truncated: bool,
) -> int | None:
    """The enabled grammars at one non-blocked boundary position, the scanner's
    own order (first holding grammar wins): the shared vendor table, then
    the `gh?_` base62 lanes, JWT (`clean` only), Slack, the opt-in bare
    40-hex class (`clean` only), and the fused PEM span (`clean` only).
    The match END, or None. ``defaults`` is the `secret_tokens` selection
    (the high-precision grammar set); the two opt-in lanes are the separate
    `github_legacy_token` and `pem_key_truncated` bits."""
    if defaults:
        for head, spec, allows_hyphen_left in _SECRET_VENDOR_ROWS:
            if boundary == "hyphen" and not allows_hyphen_left:
                continue
            if s.startswith(head, i):
                end = _secret_row_match_end(s, i + len(head), spec)
                if end is not None:
                    return end
        # github_token: one of the five `gh?_` prefixes + a maximal base62
        # run of AT LEAST 36, consumed maximally (the aws posture: one long
        # key; a shorter run is the near-miss refusal).
        for prefix in _SECRET_GITHUB_PREFIXES:
            if s.startswith(prefix, i):
                tail = _secret_run_end(s, i + 4, _SECRET_B62)
                if tail - (i + 4) >= 36:
                    return tail
        # jwt_token: case-insensitive `Bearer` + ASCII whitespace + `eyJ`
        # followed by three dot-separated key-tail segments (`clean` only).
        if boundary == "clean" and s[i : i + 6].lower() == "bearer":
            j = i + 6
            while j < len(s) and s[j] in " \t\r\n":
                j += 1
            if j > i + 6 and s.startswith("eyJ", j):
                k = j + 3
                ok = True
                for seg in range(3):
                    seg_end = _secret_run_end(s, k, _SECRET_KEY_TAIL)
                    if seg_end == k:
                        ok = False
                        break
                    k = seg_end
                    if seg < 2:
                        if k >= len(s) or s[k] != ".":
                            ok = False
                            break
                        k += 1
                if ok:
                    return k
    if defaults:
        # slack_token: case-insensitive xox[abprso]- (digit-run + -)+ alnum+.
        # Allowed on both `clean` and `hyphen` boundaries.
        # The dash at +4 opens the arm; a non-xox head there (PEM's own dash
        # head included) falls through to the other grammars. Once the head
        # ENGAGES, its decision is final (no later grammar shares the xox
        # head): a section-grammar failure is the per-grammar non-match.
        if i + 4 < len(s) and s[i + 4] == "-":
            head = s[i : i + 4].lower()
            if (
                head[0] == "x"
                and head[1] == "o"
                and head[2] == "x"
                and (head[3] in "abprso" or head[3] == "\u017f")
            ):
                j = i + 5
                sections = 0
                while True:
                    digit_start = j
                    while j < len(s) and s[j] in "0123456789":
                        j += 1
                    if j == digit_start:
                        break
                    if j >= len(s) or s[j] != "-":
                        # The final alnum class consumes digits: rewind this
                        # run and let the final-run walk below consume it.
                        j = digit_start
                        break
                    j += 1
                    sections += 1
                if sections:
                    final_start = j
                    j = _secret_run_end(s, j, _SECRET_B62)
                    if j > final_start:
                        return j
                return None
    # github_legacy_token (opt-in): a maximal hex run of EXACTLY 40 whose
    # before AND after chars are not word chars and whose left boundary is
    # `clean` (no hyphen-left match).
    if (
        boundary == "clean"
        and legacy
        and s[i] in _SECRET_HEX
        and (i == 0 or s[i - 1] not in _SECRET_LEGACY_GLUE)
    ):
        tail = _secret_run_end(s, i, _SECRET_HEX)
        if tail - i == 40 and (tail >= len(s) or s[tail] not in _SECRET_LEGACY_GLUE):
            return tail
    # pem_key / pem_key_truncated: the whole BEGIN..END block span, or (in
    # the opt-in lane) through end of text when the END never arrives.
    if boundary == "clean" and (defaults or truncated):
        pem = _secret_pem_match_at(s, i, truncated=truncated)
        if pem is not None:
            return pem
    return None


def _secret_left_boundary(s: str, i: int) -> str:
    """Mirror of `pii_impl::key_left_boundary`:
    - `'clean'`: start of input, non-tail char, complete escape, ANSI CSI,
      or PEM BEGIN head.
    - `'hyphen'`: literal `'-'` (without escape/CSI/PEM carve-out).
    - `'blocked'`: word char `[A-Za-z0-9_]` without carve-out."""
    if i == 0 or s[i - 1] not in _SECRET_KEY_TAIL:
        return "clean"
    if (
        _secret_escape_ends_before(s, i)
        or _secret_ansi_csi_ends_before(s, i)
        or _secret_pem_begin_head_at(s, i)
    ):
        return "clean"
    return "hyphen" if s[i - 1] == "-" else "blocked"


def _secret_tokens_mask(
    text: str, *, defaults: bool = True, legacy: bool = False, truncated: bool = False
) -> str:
    """The unified secret pass: one left-to-right walk over the selected
    grammar bits (the high-precision `secret_tokens` set plus the opt-in
    bare-hex and truncated-PEM lanes), every span spliced to `***`, the scan
    resuming at each span's end (spans are consumed whole, non-overlapping).
    """
    out: list[str] = []
    pos = 0
    i = 0
    while i < len(text):
        boundary = _secret_left_boundary(text, i)
        if boundary == "blocked":
            i += 1
            continue
        end = _secret_match_end_at(
            text, i, boundary=boundary, defaults=defaults, legacy=legacy, truncated=truncated
        )
        if end is None:
            i += 1
            continue
        out.append(text[pos:i])
        out.append("***")
        pos = i = end
    out.append(text[pos:])
    return "".join(out)

_SECRET_GITHUB_PREFIXES = ("ghp_", "gho_", "ghu_", "ghs_", "ghr_")
_SECRET_HEX = frozenset("0123456789abcdefABCDEF")
_SECRET_DIGITS = frozenset("0123456789")
_SECRET_UPPER = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_SECRET_LOWER = frozenset("abcdefghijklmnopqrstuvwxyz")
_SECRET_OCTAL = frozenset("01234567")
_SECRET_B62 = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)
_SECRET_AWS_TAIL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
# The shared glue class [A-Za-z0-9_-] (pii_impl's key tail charset), the
# legacy hex class's own word class [A-Za-z0-9_] (no dash), and the PEM
# label word class [A-Za-z0-9].
_SECRET_KEY_TAIL = _SECRET_B62 | {"_", "-"}
_SECRET_LEGACY_GLUE = _SECRET_B62 | {"_"}
_SECRET_PEM_WORD = _SECRET_B62

# --- the composed-token grammar ----------------------------------------------
#
# `scrub_secrets` emits a correlation token (`<head>~<digest>`) for every
# credential it redacts: the value that says which vendor row fired while the
# secret itself is gone. A token is therefore already the redacted form, and a
# value-masking lane that overwrites it destroys the correlation id the caller
# composed the two calls to keep. Every lane above applies one of the two rules
# here: drop a span that is exactly one token, or resume past a token a lane's
# narrower value class would otherwise cut through.
#
# The block sits with the secret oracle because the head set IS that oracle's
# vendor table; the lanes defined earlier in the module call these helpers at
# run time.

#: The digest half's width and alphabet (`pii_impl::TOKEN_HEX`,
#: `pii_impl::is_token_hex`): `const_hex::encode` emits lowercase only.
_TOKEN_HEX = 12
_TOKEN_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdef")

#: The emitted head's width range, in bytes: the table's narrowest (`w-`) and
#: widest (`_gitlab_session=`) rows.
_TOKEN_MIN_HEAD = 2
_TOKEN_MAX_HEAD = 16

#: Every head `scrub_secrets` emits verbatim: the vendor table's rows, the five
#: `gh?_` base62 heads (their own arm, not a table row), and the two constant
#: labels. The JWT lane's `Bearer` scheme and the Slack family head fold case,
#: so they are predicates below rather than table entries.
_SCRUB_SECRET_TOKEN_HEADS: frozenset[str] = (
    frozenset(head for head, _spec, _hyphen in _SECRET_VENDOR_ROWS)
    | frozenset(_SECRET_GITHUB_PREFIXES)
    | {"github", "PEM"}
)

def _is_canonical_value_suffix(rest: str) -> bool:
    """The trailing punctuation a masked (`***`) or preserved value may keep:
    one `,`/`;`, or one or more `)`/`]`/`}` closers optionally followed by one
    `,`/`;`. The conninfo value class would otherwise swallow it from a repr or
    a comma-delimited record and re-emit a different value on the next round."""
    if rest in ("", ",", ";"):
        return True
    closers = 0
    while closers < len(rest) and rest[closers] in ")]}":
        closers += 1
    return closers > 0 and (
        len(rest) == closers or (len(rest) == closers + 1 and rest[closers] in ",;")
    )


def _is_scrub_secret_head(head: str) -> bool:
    """Whether `head` is one of the heads `scrub_secrets` emits verbatim."""
    if head in _SCRUB_SECRET_TOKEN_HEADS:
        return True
    # The JWT lane's head is the `Bearer` scheme it matched, verbatim.
    if _ascii_lower(head) == "bearer":
        return True
    # The Slack family head: `xox` plus the IGNORECASE family letter, which
    # admits `ſ` (U+017F) for `s` and so widens the head to 5 bytes.
    if len(head) in (4, 5) and _ascii_lower(head[:3]) == "xox":
        family = head[3:]
        return family == "\u017f" or (len(family) == 1 and _ascii_lower(family) in "abprso")
    return False


def _correlation_token_at(text: str, start: int) -> tuple[str, int] | None:
    """The head and end offset of a `scrub_secrets` correlation token opening
    at `start`, or `None`: exactly `<head>~<12 lowercase hex>`. The `~` search
    is bounded to one head's width, so the parse is O(1) in the input."""
    window = text[start : start + _TOKEN_MAX_HEAD + 1]
    tilde = window.find("~")
    if tilde < _TOKEN_MIN_HEAD or tilde > _TOKEN_MAX_HEAD:
        return None
    head = window[:tilde]
    if not _is_scrub_secret_head(head):
        return None
    digest_start = start + tilde + 1
    digest = text[digest_start : digest_start + _TOKEN_HEX]
    if len(digest) != _TOKEN_HEX or any(ch not in _TOKEN_HEX_CHARS for ch in digest):
        return None
    return (head, digest_start + _TOKEN_HEX)


def _correlation_token_end(text: str, start: int) -> int | None:
    """The end offset of a `scrub_secrets` correlation token opening at
    `start`, or `None`."""
    found = _correlation_token_at(text, start)
    return None if found is None else found[1]


def _is_correlation_token(value: str) -> bool:
    """Whether `value` is exactly one composed correlation token, i.e.
    already redacted."""
    return _correlation_token_end(value, 0) == len(value)


def _except_correlation_tokens(
    text: str, spans: list[tuple[int, int]]
) -> list[tuple[int, int]]:
    """Drop the spans that are exactly one composed correlation token, leaving
    the value verbatim. A span holding a token AND other material is never
    dropped (the composite-container rule: `user:<token>` userinfo, multi-pair
    cookie values)."""
    return [span for span in spans if not _is_correlation_token(text[span[0] : span[1]])]


class _ConninfoOpenQuotes:
    """Monotonic line-scoped tracker for unescaped quotes before a conninfo
    value, reset at each line break. Each value reads the state at its start,
    so a later JSON-shaped suffix cannot masquerade as its enclosing wrapper."""

    __slots__ = ("scan_pos", "double_open", "single_open")

    def __init__(self) -> None:
        self.scan_pos = 0
        self.double_open = False
        self.single_open = False

    def opens_at(self, text: str, pos: int) -> tuple[bool, bool]:
        i = self.scan_pos
        while i < pos:
            ch = text[i]
            if ch in "\r\n":
                self.double_open = False
                self.single_open = False
                i += 1
            elif ch == "\\":
                run_start = i
                while i < pos and text[i] == "\\":
                    i += 1
                if (
                    i < pos
                    and text[i] in "\"'"
                    and (i - run_start) % 2 == 1
                ):
                    i += 1
            elif ch == '"':
                self.double_open = not self.double_open
                i += 1
            elif ch == "'":
                self.single_open = not self.single_open
                i += 1
            else:
                i += 1
        self.scan_pos = pos
        return (self.double_open, self.single_open)


def _quoted_value_end(text: str, open_pos: int) -> int | None:
    quote = text[open_pos]
    i = open_pos + 1
    last_pair: int | None = None
    n = len(text)
    while i < n:
        if text[i] == "\\":
            if i + 1 < n and text[i + 1] != "\n":
                i += 2
                continue
            break
        if text[i] == quote:
            if i + 1 < n and text[i + 1] == quote:
                last_pair = i
                i += 2
                continue
            return i + 1
        i += 1
    return None if last_pair is None else last_pair + 1


_CONNINFO_NO_POS = -1
_MAX_CONNINFO_ARITY = 8


def _conninfo_line_spans(
    text: str, pos: int, arity: int
) -> list[list[int | str]]:
    n = len(text)
    at = min(max(pos, 0), n)
    line_start = max(text.rfind("\r", 0, at), text.rfind("\n", 0, at)) + 1
    line_ends = [p for p in (text.find("\r", at), text.find("\n", at)) if p >= 0]
    line_end = min(line_ends) if line_ends else n
    spans: list[list[int | str]] = []
    top: int | None = None
    i = line_start
    while i < line_end:
        ch = text[i]
        quote_start: tuple[int, str] | None = None
        if arity == 0:
            if ch in "\"'":
                back = 0
                k = i
                while k > line_start and text[k - 1] == "\\":
                    back += 1
                    k -= 1
                if back % 2 == 0:
                    quote_start = (i, ch)
        elif ch == "\\":
            j = i
            while j < line_end and text[j] == "\\":
                j += 1
            if j - i == arity and j < line_end and text[j] in "\"'":
                quote_start = (i, text[j])
            else:
                i = j
                continue
        if quote_start is not None:
            marker_start, quote = quote_start
            end = None
            for stride in (
                (1,)
                if arity == 0
                else (
                    arity + 1 if arity % 2 == 1 else arity + 2,
                    arity + 2 if arity % 2 == 1 else arity + 1,
                )
            ):
                end = _wrapper_json_string_end_with_stride(
                    text, marker_start, quote, arity, stride
                )
                if end is not None:
                    break
            if end is None or end > line_end:
                break
            if top is not None and spans[top][2] == "{":
                after = _skip_serialized_json_ws(text, end, arity)
                if after < n and text[after] == ":":
                    content_start = marker_start + arity + 1
                    content_end = end - (arity + 1)
                    if content_start <= content_end:
                        name = text[content_start:content_end]
                        if (
                            "\\" in name
                            or _ascii_lower(name) in _CRED_PARAM_NAMES_EXTENDED
                        ):
                            spans[top][3] = marker_start
            i = end
            continue
        if ch in "{([":
            spans.append(
                [
                    i,
                    _CONNINFO_NO_POS,
                    ch,
                    _CONNINFO_NO_POS,
                    _CONNINFO_NO_POS if top is None else top,
                ]
            )
            top = len(spans) - 1
            i += 1
            continue
        if ch in "})]":
            if top is not None and (spans[top][2], ch) in (
                ("{", "}"),
                ("[", "]"),
                ("(", ")"),
            ):
                spans[top][1] = i
                parent = int(spans[top][4])
                top = None if parent < 0 else parent
            i += 1
            continue
        i += 1
    return spans


def _conninfo_span_at(
    text: str, pos: int, arity: int
) -> list[int | str] | None:
    if arity > _MAX_CONNINFO_ARITY:
        return None
    spans = _conninfo_line_spans(text, pos, arity)
    current: int | None = None
    for idx, span in enumerate(spans):
        if int(span[0]) < pos:
            current = idx
        else:
            break
    while current is not None:
        span = spans[current]
        if int(span[0]) < pos and (
            int(span[1]) == _CONNINFO_NO_POS or pos <= int(span[1])
        ):
            return span
        parent = int(span[4])
        current = None if parent < 0 else parent
    return None


def _conninfo_json_sibling_or_closer_starts_at(text: str, pos: int) -> bool:
    if pos >= len(text):
        return False
    ch = text[pos]
    if ch in "\\\"'{}[]-" or ch.isdigit():
        return True
    for literal in ("true", "false", "null"):
        if text.startswith(literal, pos):
            nxt = pos + len(literal)
            return nxt >= len(text) or not (
                text[nxt].isascii() and (text[nxt].isalnum() or text[nxt] == "_")
            )
    return False


def _conninfo_json_sibling_starts_at(text: str, pos: int) -> bool:
    return text[pos : pos + 1] not in ("}", "]") and (
        _conninfo_json_sibling_or_closer_starts_at(text, pos)
    )


def _conninfo_whitespace_separated_json_sibling(text: str, after_quote: int) -> bool:
    pos = after_quote
    skipped = False
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch in "\r\n" or not ch.isspace():
            break
        skipped = True
        pos += 1
    return skipped and _conninfo_json_sibling_starts_at(text, pos)


def _conninfo_quote_tail(text: str, start: int, quote_pos: int) -> str:
    """Classify the tail after a plain conninfo value quote as one of
    ``clean``, ``rejected``, or ``not_json``."""
    span = _conninfo_span_at(text, start, 0)
    if span is None:
        return "not_json"
    active = _conninfo_span_at(text, quote_pos, 0)
    if active is None or active[0] != span[0]:
        return "not_json"
    after_ws = _skip_hspace(text, quote_pos + 1)
    ch = text[after_ws : after_ws + 1]
    if ch in ("}", "]"):
        json_shaped = True
    elif ch == ",":
        after_comma = _skip_hspace(text, after_ws + 1)
        close_pos = int(span[1])
        json_shaped = _conninfo_json_sibling_or_closer_starts_at(
            text, after_comma
        ) or (close_pos != _CONNINFO_NO_POS and close_pos > quote_pos)
    else:
        json_shaped = False
    if not json_shaped:
        return "not_json"
    close_pos = int(span[1])
    cred_pos = int(span[3])
    clean = (
        close_pos != _CONNINFO_NO_POS
        and close_pos >= quote_pos + 1
        and close_pos < len(text)
        and not (cred_pos != _CONNINFO_NO_POS and cred_pos >= quote_pos + 1)
        and _is_strict_json_sibling_sequence_tail(
            text[: close_pos + 1],
            quote_pos + 1,
            False,
            False,
            "representation",
            _QuoteCloserMemo(),
            allow_logfmt_tail=True,
        )
    )
    return "clean" if clean else "rejected"


def _conninfo_line_bounds(text: str, at: int) -> tuple[int, int]:
    line_start = max(text.rfind("\n", 0, at), text.rfind("\r", 0, at)) + 1
    ends = [pos for pos in (text.find("\n", at), text.find("\r", at)) if pos != -1]
    line_end = min(ends) if ends else len(text)
    return line_start, line_end


def _conninfo_skip_hspace_back(text: str, at: int, floor: int) -> int:
    i = at
    while i > floor and text[i - 1] in " \t":
        i -= 1
    return i


def _conninfo_ends_with_escaped_line_break(
    text: str, at: int, floor: int
) -> bool:
    """Whether the indentation ending at ``at`` immediately follows an escaped
    line break whose backslash run is odd (an active escape)."""
    if (
        at < floor + 2
        or text[at - 1] not in "nr"
        or text[at - 2] != "\\"
    ):
        return False
    run_start = at - 2
    while run_start > floor and text[run_start - 1] == "\\":
        run_start -= 1
    return ((at - 1) - run_start) % 2 == 1


def _conninfo_record_value_prefix_ok(
    text: str, line_start: int, opener: int
) -> bool:
    before = _conninfo_skip_hspace_back(text, opener, line_start)
    if before == line_start or _conninfo_ends_with_escaped_line_break(
        text, before, line_start
    ):
        return True
    if text[before - 1] != ":":
        return False
    key_end = _conninfo_skip_hspace_back(text, before - 1, line_start)
    if key_end <= line_start:
        return False
    key_quote = text[key_end - 1]
    if key_quote not in "\"'":
        return False
    if _has_odd_preceding_backslashes_since(text, key_end - 1, line_start):
        return False
    j = key_end - 2
    while True:
        if j < line_start:
            return False
        if text[j] == key_quote and not _has_odd_preceding_backslashes_since(
            text, j, line_start
        ):
            break
        if ord(text[j]) < 0x20:
            return False
        if j == line_start:
            return False
        j -= 1
    key_start = _conninfo_skip_hspace_back(text, j, line_start)
    return (
        key_start == line_start
        or _conninfo_ends_with_escaped_line_break(text, key_start, line_start)
        or text[key_start - 1] in '{,['
    )


def _conninfo_record_value_prefix_sequence_ok(
    text: str, line_start: int, line_end: int, opener: int
) -> bool:
    """Whether complete strict JSON items precede `opener` on this line."""
    bounded = text[:line_end]
    pos = line_start
    memo = _QuoteCloserMemo()
    while pos < line_end:
        end = _strict_json_sibling_item_end(
            bounded, pos, False, False, "representation", memo
        )
        if end is None:
            return False
        comma = _skip_hspace(bounded, end)
        if comma >= line_end or bounded[comma] != ",":
            return False
        next_pos = _skip_hspace(bounded, comma + 1)
        if next_pos <= pos or next_pos >= line_end:
            return False
        if next_pos == opener:
            return True
        pos = next_pos
    return False


def _conninfo_line_credential_keys(
    text: str, line_start: int, line_end: int, *, allow_escaped_ws: bool = False
) -> tuple[dict[int, list[int]], list[tuple[int, int]]]:
    keys: dict[int, list[int]] = {}
    events: list[tuple[int, int]] = [(line_start, 0)]
    depth = 0
    i = line_start
    while i < line_end:
        ch = text[i]
        if ch in "\"'":
            back = 0
            k = i
            while k > line_start and text[k - 1] == "\\":
                back += 1
                k -= 1
            if back % 2 == 0:
                end = _wrapper_json_string_end_with_stride(text, i, ch, 0, 1)
                if end is None or end > line_end:
                    break
                after = _skip_json_ws(text, end, allow_escaped_ws)
                if after < len(text) and text[after] == ":":
                    content_start = i + 1
                    content_end = end - 1
                    if content_start <= content_end:
                        name = text[content_start:content_end]
                        if (
                            "\\" in name
                            or _ascii_lower(name) in _CRED_PARAM_NAMES_EXTENDED
                        ):
                            keys.setdefault(depth, []).append(i)
                i = end
                continue
        if ch in "{([":
            depth += 1
            events.append((i, depth))
            i += 1
            continue
        if ch in "})]":
            depth = max(0, depth - 1)
            events.append((i, depth))
            i += 1
            continue
        i += 1
    return keys, events


def _conninfo_line_has_credential_key_in(
    text: str,
    line_start: int,
    line_end: int,
    start: int,
    stop: int,
    *,
    allow_escaped_ws: bool = False,
) -> bool:
    keys, events = _conninfo_line_credential_keys(
        text, line_start, line_end, allow_escaped_ws=allow_escaped_ws
    )
    depth = 0
    for pos, event_depth in events:
        if pos <= start:
            depth = event_depth
        else:
            break
    return any(start <= pos <= stop for pos in keys.get(depth, ()))


def _conninfo_sibling_tail_end(text: str, start: int, stop: int) -> int | None:
    """Exclusive clean record endpoint before any independent trailing text."""
    independent_end: list[int] = []
    if not _is_strict_json_sibling_sequence_tail(
        text[: stop + 1],
        start,
        False,
        False,
        "representation",
        _QuoteCloserMemo(),
        allow_logfmt_tail=True,
        independent_tail_end=independent_end,
    ):
        return None
    return independent_end[0] if independent_end else stop + 1


def _conninfo_quote_closes_record_field(
    text: str, quote_pos: int, enclosing: tuple[object, ...] | None
) -> str:
    if enclosing is None:
        return "no"
    wrapper, opener_quote, arity, closer_start, _closer_end = enclosing
    if quote_pos + 1 == closer_start:
        return "close"
    if quote_pos < closer_start:
        if closer_start >= len(text):
            return "no"
        tail_start = _skip_json_ws(text, quote_pos + 1, True)
        if _is_strict_json_sibling_sequence_tail(
            text[:closer_start],
            quote_pos + 1,
            False,
            False,
            "representation",
            _QuoteCloserMemo(),
            allow_logfmt_tail=True,
            allow_escaped_ws=True,
        ):
            if _conninfo_line_has_credential_key_in(
                text,
                opener_quote + 1,
                closer_start,
                tail_start,
                closer_start - 1,
                allow_escaped_ws=True,
            ):
                return "reject"
            return "close"
        wrapper_start = _skip_json_ws(text, opener_quote + 1, True)
        wrapper_starts_container = (
            wrapper_start < len(text) and text[wrapper_start] in "{["
        )
        has_wrapper_credential_key = _conninfo_line_has_credential_key_in(
            text,
            opener_quote + 1,
            closer_start,
            tail_start,
            closer_start - 1,
            allow_escaped_ws=True,
        )
        marker_start = quote_pos
        while marker_start > 0 and text[marker_start - 1] == "\\":
            marker_start -= 1
        serialized_arity = quote_pos - marker_start
        serialized_span = (
            _conninfo_span_at(text, quote_pos, serialized_arity)
            if serialized_arity > 0
            else None
        )
        has_serialized_credential_key = (
            serialized_span is not None
            and int(serialized_span[3]) != _CONNINFO_NO_POS
            and int(serialized_span[3]) >= quote_pos + 1
        )
        tail_is_json_shaped = _conninfo_json_sibling_or_closer_starts_at(
            text, tail_start
        ) or (
            text[tail_start : tail_start + 1] == ","
            and (
                _conninfo_json_sibling_or_closer_starts_at(
                    text, _skip_json_ws(text, tail_start + 1, True)
                )
                or has_wrapper_credential_key
            )
        )
        if tail_is_json_shaped and (
            wrapper_starts_container
            or has_wrapper_credential_key
            or has_serialized_credential_key
        ):
            return "reject"
        return "no"
    if _conninfo_whitespace_separated_json_sibling(text, quote_pos + 1):
        if quote_pos != closer_start or arity != 0 or wrapper[0]:
            return "no"
        line_start, line_end = _conninfo_line_bounds(text, quote_pos)
        if not _conninfo_record_value_prefix_ok(
            text, line_start, opener_quote
        ) and not _conninfo_record_value_prefix_sequence_ok(
            text, line_start, line_end, opener_quote
        ):
            return "no"
        return "reject"
    nxt = text[quote_pos + 1 : quote_pos + 2]
    if nxt not in (",", ";", "&", ")", "]", "}"):
        return "no"
    rest = _skip_hspace(text, quote_pos + 2)
    if rest >= len(text) or text[rest] in "\r\n":
        return "close"
    if (
        nxt not in (",", "}", "]")
        or quote_pos != closer_start
        or arity != 0
        or wrapper[0]
    ):
        return "no"
    if nxt == ",":
        after_comma = _skip_hspace(text, quote_pos + 2)
        if not _conninfo_json_sibling_or_closer_starts_at(text, after_comma):
            return "no"
    line_start, line_end = _conninfo_line_bounds(text, quote_pos)
    if not _conninfo_record_value_prefix_ok(
        text, line_start, opener_quote
    ) and not _conninfo_record_value_prefix_sequence_ok(
        text, line_start, line_end, opener_quote
    ):
        return "no"
    stop = line_end - 1
    if stop <= quote_pos:
        return "no"
    record_end = _conninfo_sibling_tail_end(text, quote_pos + 1, stop)
    if record_end is None:
        return "reject"
    if _conninfo_line_has_credential_key_in(
        text, line_start, line_end, quote_pos + 1, record_end - 1
    ):
        return "reject"
    return "close"


def _conninfo_escaped_quote_needs_container(
    text: str, after_quote: int, arity: int
) -> bool:
    """Whether the bytes after an escaped closing quote make the quote a
    serialized container value or closer, requiring container containment."""
    after_ws = _skip_serialized_json_ws(text, after_quote, arity)
    after_ws_ch = text[after_ws : after_ws + 1]
    if after_ws_ch in (")", "]", "}"):
        return True
    if after_ws_ch != ",":
        return _conninfo_json_sibling_or_closer_starts_at(text, after_ws)
    return after_ws == after_quote or _conninfo_json_sibling_or_closer_starts_at(
        text, _skip_serialized_json_ws(text, after_ws + 1, arity)
    )


def _conninfo_unquoted_tail_end(
    text: str,
    start: int,
    stop_at_start: bool,
    record_enclosing: tuple[object, ...] | None,
    open_quotes: _ConninfoOpenQuotes,
    memo: _AnchorScanMemo,
) -> int:
    double_open, single_open = open_quotes.opens_at(text, start)
    enclosing_quote = (
        record_enclosing[0][1] if record_enclosing is not None else None
    )
    rejected_json_tail = False
    end = start
    n = len(text)
    while end < n:
        ch = text[end]
        if ch in "\r\n" or (
            not rejected_json_tail and (ch.isspace() or ch == "&")
        ):
            break
        if stop_at_start or end > start:
            if ch in "\"'":
                backslashes = 0
                probe = end
                while probe > start and text[probe - 1] == "\\":
                    backslashes += 1
                    probe -= 1
                if backslashes % 2 == 0:
                    enclosing_open = double_open if ch == '"' else single_open
                    doubled_quote = end > start and text[end - 1] == ch
                    closes_enclosing_at_value_end = (
                        end == start and stop_at_start and enclosing_open and not doubled_quote
                    )
                    canonical_redacted_prefix = text[start:end] == "***"
                    quote_tail = _conninfo_quote_tail(text, start, end)
                    json_close = quote_tail == "clean"
                    if quote_tail == "rejected":
                        rejected_json_tail = True
                    record_field = "no"
                    if (
                        record_enclosing is not None
                        and not doubled_quote
                        and not rejected_json_tail
                        and end > start
                    ):
                        record_field = _conninfo_quote_closes_record_field(
                            text, end, record_enclosing
                        )
                        if record_field == "reject":
                            rejected_json_tail = True
                    follows_boundary = end + 1 >= n or (
                        text[end + 1] in "\r\n" or text[end + 1].isspace()
                    )
                    if (
                        enclosing_open
                        and not doubled_quote
                        and record_field != "reject"
                        and (
                            closes_enclosing_at_value_end
                            or canonical_redacted_prefix
                            or json_close
                            or (follows_boundary and not rejected_json_tail)
                            or record_field == "close"
                        )
                    ):
                        break
            if ch == "\\" and (end + 1 >= n or text[end + 1] != "\\"):
                next_quote = text[end + 1 : end + 2]
                if next_quote == '"':
                    enclosing_open = double_open or enclosing_quote == '"'
                elif next_quote == "'":
                    enclosing_open = single_open or enclosing_quote == "'"
                else:
                    enclosing_open = False
                if enclosing_open:
                    quote_pos = end + 1
                    run_start_pos = end
                    while run_start_pos > start and text[run_start_pos - 1] == "\\":
                        run_start_pos -= 1
                    arity = end - run_start_pos + 1
                    needs_container = _conninfo_escaped_quote_needs_container(
                        text, quote_pos + 1, arity
                    )
                    if needs_container:
                        span = _conninfo_span_at(text, start, arity)
                        active = _conninfo_span_at(text, quote_pos, arity)
                        container_ok = (
                            span is not None
                            and int(span[1]) != _CONNINFO_NO_POS
                            and int(span[1]) >= quote_pos + 1
                            and active is not None
                            and active[0] == span[0]
                            and not (
                                int(span[3]) != _CONNINFO_NO_POS
                                and int(span[3]) >= quote_pos + 1
                            )
                        )
                        if container_ok:
                            run_start = _serialized_outer_quote_run_start(
                                text, end, start, memo.quote_closer
                            )
                            if run_start is not None:
                                return run_start
                        rejected_json_tail = True
                    elif not rejected_json_tail:
                        run_start = _serialized_outer_quote_run_start(
                            text, end, start, memo.quote_closer
                        )
                        if run_start is not None:
                            return run_start
        end += 1
    return end


def _conninfo_credential_value(
    text: str,
    value_start: int,
    open_quotes: _ConninfoOpenQuotes,
    memo: _AnchorScanMemo,
) -> tuple[str, int]:
    enclosing = _enclosing_wrapper_at(text, value_start, memo)
    if enclosing is not None:
        _wrapper, _opener_quote, _arity, closer_start, closer_end = enclosing
        if closer_start <= value_start < closer_end:
            return ("absent", value_start)
    else:
        closer_start = None
    clamp_enabled = False
    if enclosing is not None:
        if enclosing[0][0] is False and enclosing[2] == 0:
            clamp_enabled = (
                value_start < len(text)
                and text[value_start] == "\\"
                and _conninfo_quote_tail(text, value_start, enclosing[3]) == "clean"
            )
        elif enclosing[2] <= 8:
            if not _conninfo_escaped_quote_needs_container(
                text, closer_end, enclosing[2]
            ):
                clamp_enabled = True
            else:
                closer_last = max(0, closer_end - 1)
                span = _conninfo_span_at(text, value_start, enclosing[2])
                active = _conninfo_span_at(text, closer_last, enclosing[2])
                clamp_enabled = (
                    span is not None
                    and int(span[1]) != _CONNINFO_NO_POS
                    and int(span[1]) > closer_last
                    and active is not None
                    and active[0] == span[0]
                    and not (
                        int(span[3]) != _CONNINFO_NO_POS
                        and int(span[3]) >= closer_end
                    )
                )
        else:
            clamp_enabled = False

    def clamp_wrapper(end: int) -> int:
        if not clamp_enabled or closer_start is None or value_start >= closer_start:
            return end
        return min(end, closer_start)

    if value_start < len(text) and text[value_start] in "\"'":
        quoted_end = _quoted_value_end(text, value_start)
        if quoted_end is not None:
            tail_end = clamp_wrapper(
                _conninfo_unquoted_tail_end(
                    text, quoted_end, True, enclosing, open_quotes, memo
                )
            )
            if tail_end > quoted_end and not _is_canonical_value_suffix(
                text[quoted_end:tail_end]
            ):
                return ("mask", tail_end)
            if quoted_end >= value_start + 2 and _is_correlation_token(
                text[value_start + 1 : quoted_end - 1]
            ):
                return ("preserve", quoted_end)
            return ("mask", clamp_wrapper(quoted_end))
    end = clamp_wrapper(
        _conninfo_unquoted_tail_end(
            text, value_start, False, enclosing, open_quotes, memo
        )
    )
    if end == value_start:
        return ("absent", value_start)
    run = text[value_start:end]
    if run.startswith("***"):
        if _is_canonical_value_suffix(run[3:]):
            return ("mask", value_start + 3)
        return ("mask", end)
    token_end = _correlation_token_end(text, value_start)
    if (
        token_end is not None
        and token_end <= end
        and _is_canonical_value_suffix(text[token_end:end])
    ):
        return ("preserve", end)
    return ("mask", end)


def _oauth_value_frame_after(
    text: str, delim: int
) -> tuple[tuple[str, str], int]:
    value = _skip_hspace(text, delim + 1)
    if (
        text[value : value + 3] == "\\\\\\"
        and value + 3 < len(text)
        and text[value + 3] in "\"'"
    ):
        return (("escaped_wrapper_quoted", text[value + 3]), value + 4)
    if (
        text[value : value + 2] == "\\\\"
        and value + 2 < len(text)
        and text[value + 2] in "\"'"
    ):
        return (("double_escaped_quoted", text[value + 2]), value)
    frame = _quote_frame_at(text, value)
    if frame is None:
        return (("unquoted", ""), value)
    (escaped, quote), length = frame
    return (("escaped_quoted" if escaped else "quoted", quote), value + length)


def _oauth_anchor_chain_start(
    text: str,
    after_quote: int,
    mode: str,
    query_field: bool,
    memo: _AnchorScanMemo,
    anchors: _PreservedAnchors = _ANCHORS_NONE,
) -> int | None:
    """Canonical anchor after a handoff separator, for partial-owner and
    active-owner direct escaped-frame scans."""
    n = len(text)
    if after_quote >= n:
        return None
    next_pos = after_quote
    char = text[next_pos]
    if char in " \t":
        next_pos = _skip_python_non_eol_space(text, next_pos)
    elif char in ",;&":
        next_pos = _skip_hspace(text, next_pos + 1)
    elif char in ")]}":
        while next_pos < n and text[next_pos] in ")]}":
            next_pos += 1
        next_pos = _skip_hspace(text, next_pos)
    elif char in "|/":
        next_pos += 1
    else:
        return None
    candidate = _classify_anchor_at(text, next_pos)
    if candidate is None:
        return None
    if mode == "handoff":
        return next_pos
    if mode == "active":
        covered = _active_owner_covers_anchor(
            text, candidate, anchors, query_field, memo
        )
        return next_pos if covered else None
    return next_pos if candidate.family == "oauth" else None


def _active_owner_covers_anchor(
    text: str,
    candidate: _AnchorCandidate,
    anchors: _PreservedAnchors,
    query_field: bool,
    memo: _AnchorScanMemo,
) -> bool:
    """Whether an active owner proves complete coverage of `candidate` through
    a safe tail."""
    if candidate.family == "pem":
        return False
    if candidate.family != "auth_strict":
        return _is_delegable_anchor_at(text, candidate, anchors, query_field, memo)
    if anchors.auth_strict:
        return _is_delegable_anchor_at(text, candidate, anchors, query_field, memo)
    if not (anchors.auth_extended or anchors.auth_legacy):
        return False
    end = _legacy_extended_auth_anchor_final_end(
        text, candidate, anchors, memo, use_redacted_fast_path=True
    )
    if end is not None and _auth_tail_covers(
        text, end, query_field, anchors, memo, use_redacted_fast_path=True
    ):
        return True
    end = _legacy_extended_auth_anchor_final_end(
        text, candidate, anchors, memo, use_redacted_fast_path=False
    )
    return end is not None and _auth_tail_covers(
        text, end, query_field, anchors, memo, use_redacted_fast_path=False
    )


def _redacted_auth_value_final_end(
    text: str,
    cred_start: int,
    frame: tuple[str, str],
    wrapper: _QuoteFrame | None,
    anchors: _PreservedAnchors,
    bare_kind: str,
    memo: _AnchorScanMemo,
) -> int | None:
    query_field = _bare_query_field(bare_kind)
    kind, quote = frame
    after = cred_start + 3
    if after >= len(text) or text[after] in "\r\n":
        return after
    if kind == "bare":
        end = _strict_preserved_prefix_end(
            text, cred_start, anchors, query_field, memo
        )
        if end is None and _is_anchor_separator_at(
            text, after, anchors, query_field, memo
        ):
            end = after
        if end is None:
            if after < len(text) and text[after] in "\"'\\":
                end = after
            else:
                return None
    elif kind in ("quoted", "wrapper_quoted"):
        if after >= len(text) or text[after] != quote:
            return None
        end = after
    elif kind == "escaped_quoted":
        if text[after : after + 2] != "\\" + quote:
            return None
        end = after
    else:
        if text[after : after + 3] != "\\\\" + quote:
            return None
        end = after
    closer = {
        "bare": 0,
        "quoted": 1,
        "wrapper_quoted": 1,
        "escaped_quoted": 2,
        "double_escaped_quoted": 3,
    }[kind]
    element_end = end + closer
    after_element = _skip_hspace(text, element_end)
    if text[after_element : after_element + 1] != ",":
        return element_end
    nxt = _comma_ows_list_continuation(
        text,
        after_element,
        _STRICT_COMMA_OWS_LIST,
        anchors,
        query_field,
        False,
        memo,
        None,
        wrapper,
    )
    if nxt is None:
        return element_end
    tail_kind, tail_end = _scan_preserved_list_tail(
        text, nxt, bare_kind, wrapper, cred_start, anchors, memo
    )
    return tail_end if tail_kind == "all" else None


def _legacy_extended_auth_anchor_final_end(
    text: str,
    candidate: _AnchorCandidate,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    *,
    use_redacted_fast_path: bool,
) -> int | None:
    """The final byte end of a credential an active legacy or extended auth
    lane completely covers for `candidate`, or `None`. The caller retries
    without the redacted fast path if the remaining tail rejects."""
    delim = candidate.delimiter
    if delim is None:
        return None
    before = delim
    while before > 0 and text[before - 1] in " \t":
        before -= 1
    name_frame = _quote_frame_before(text, before, 0)
    name_end = before if name_frame is None else before - name_frame[1]
    key_had_closing_quote = name_end != before
    (
        frame,
        value_start,
        _raw_value_start,
        _key_had_closing_quote,
        empty_wrapper_closer,
        enclosing_wrapper,
    ) = _auth_value_frame_at(
        text, candidate.start, delim, key_had_closing_quote, memo
    )
    if empty_wrapper_closer:
        return None
    inner_bare_kind = _bare_frame_kind_at(
        text, candidate.start, delim, key_had_closing_quote
    )
    disabled = _ANCHORS_NONE
    owner_memo = _AnchorScanMemo()
    owner_memo.quote_closer = memo.quote_closer
    owner_memo.anchor_probe_stop = True
    separator = _known_scheme_separator(text, value_start)
    cred_start = separator[1] if separator is not None else value_start
    if use_redacted_fast_path and text.startswith("***", cred_start):
        # An exact redacted value has no owner span. Use its fixed-point proof
        # directly instead of rejecting the remaining chain per hop. Token
        # material after the stars still belongs to the ordinary grammar.
        end = _redacted_auth_value_final_end(
            text,
            cred_start,
            frame,
            enclosing_wrapper,
            anchors,
            inner_bare_kind,
            owner_memo,
        )
        if end is not None:
            return end
    value_span: tuple[int, int] | None = None
    if anchors.auth_legacy:
        span = _auth_headers_value(text, candidate.start, disabled, owner_memo)
        if span is not None:
            start, end = span
            if frame == ("bare", "="):
                end = _auth_bare_query_value_end(text, start, end)
            if end > start:
                value_span = (start, end)
    if value_span is None and anchors.auth_extended:
        span = _auth_extended_value(
            text,
            value_start,
            candidate.start,
            frame,
            inner_bare_kind,
            disabled,
            owner_memo,
            enclosing_wrapper=enclosing_wrapper,
        )
        if span is not None:
            start, end = span
            if frame == ("bare", "="):
                end = _auth_bare_query_value_end(text, start, end)
            if end > start:
                value_span = (start, end)
    if value_span is not None:
        _start, end = value_span
        kind, quote = frame
        if kind == "bare":
            return end
        if kind in ("quoted", "wrapper_quoted"):
            return end + 1 if text[end : end + 1] == quote else end
        if kind == "escaped_quoted":
            return end + 2 if text[end : end + 2] == "\\" + quote else end
        if text[end : end + 3] == "\\\\" + quote:
            return end + 3
        return end
    return None


def _auth_tail_covers(
    text: str,
    from_pos: int,
    query_field: bool,
    anchors: _PreservedAnchors,
    memo: _AnchorScanMemo,
    *,
    use_redacted_fast_path: bool,
) -> bool:
    """Whether the tail starting at `from_pos` is safe, or continues into an
    anchor an active owner completely covers."""
    pos = from_pos
    while True:
        decision, next_pos = _handoff_tail_transition(text, pos, query_field, memo)
        if decision == "accept":
            return True
        if decision == "reject" or next_pos is None:
            return False
        candidate = _classify_anchor_at(text, next_pos)
        if candidate is None:
            return False
        if candidate.family == "auth_strict" and not anchors.auth_strict:
            if not (anchors.auth_extended or anchors.auth_legacy):
                return False
            end = _legacy_extended_auth_anchor_final_end(
                text,
                candidate,
                anchors,
                memo,
                use_redacted_fast_path=use_redacted_fast_path,
            )
            if end is None:
                return False
            pos = end
            continue
        return _is_delegable_anchor_at(text, candidate, anchors, query_field, memo)


def _oauth_value_span(
    text: str,
    i: int,
    frame: tuple[str, str],
    query_field: bool,
    frame_enclosed: bool,
    chain_mode: str,
    memo: _AnchorScanMemo,
    anchors: _PreservedAnchors = _ANCHORS_NONE,
) -> tuple[int, int, bool] | None:
    kind, quote = frame
    span: tuple[int, int] | None
    if kind == "unquoted":
        span = _oauth_value_span_unquoted(text, i, query_field, chain_mode, memo)
    elif kind == "quoted":
        span = _oauth_value_span_quoted(
            text, i, quote, query_field, memo.quote_closer
        )
    elif kind == "escaped_quoted":
        return _oauth_value_span_escaped(
            text,
            i,
            quote,
            query_field,
            frame_enclosed,
            chain_mode,
            memo,
            anchors,
        )
    elif kind == "escaped_wrapper_quoted":
        span = _oauth_value_span_escaped_wrapper(
            text, i, quote, memo.quote_closer
        )
    else:
        span = _oauth_value_span_double_escaped(
            text, i, quote, frame_enclosed, query_field, chain_mode, memo
        )
    # The third element marks an escaped candidate closer consumed into a
    # dirty suffix, which partial-owner handoff validation must reject.
    return None if span is None else (span[0], span[1], False)


def _escaped_wrapper_outer_quote_decision(
    text: str,
    subframe_quote_pos: int,
    quote: str,
    memo: _QuoteCloserMemo,
) -> str | None:
    run_start = subframe_quote_pos + 1
    if run_start >= len(text) or text[run_start] != "\\":
        return None
    outer_quote = run_start
    while outer_quote < len(text) and text[outer_quote] == "\\":
        outer_quote += 1
    if (
        outer_quote >= len(text)
        or text[outer_quote] != quote
        or (outer_quote - run_start) % 4 != 1
    ):
        return None
    return _classify_even_quote_suffix(text, outer_quote, quote, False, memo)


def _oauth_value_span_escaped_wrapper(
    text: str,
    start: int,
    quote: str,
    memo: _QuoteCloserMemo,
) -> tuple[int, int] | None:
    n = len(text)
    end = start
    deferred_safe: int | None = None
    escaped_quote_content = False
    while end < n:
        ch = text[end]
        if ch in "\r\n":
            break
        if deferred_safe is not None and ch in " \t,;&":
            nxt = _skip_hspace(text, end if ch in " \t" else end + 1)
            if nxt >= n or text[nxt] in "\r\n":
                return (start, deferred_safe)
            if _is_non_anchor_logfmt_field_at(text, nxt):
                end = nxt
                continue
            deferred_safe = None
            escaped_quote_content = True
            continue
        if ch == "\\":
            run_start = end
            while end < n and text[end] == "\\":
                end += 1
            slashes = end - run_start
            if end >= n:
                end = n - 1 if slashes % 2 == 1 else n
                break
            if text[end] == quote:
                if (
                    slashes % 4 == 1
                    and text[end + 1 : end + 2] == quote
                    and (
                        end + 2 >= n
                        or text[end + 2] in "\r\n"
                        or _is_json_outer_quote_closer(text, end + 1, memo)
                    )
                ):
                    final_end = deferred_safe if deferred_safe is not None else end - 1
                    return (start, final_end) if final_end > start else None
                rem = slashes % 8
                if rem == 3:
                    decision = _escaped_wrapper_outer_quote_decision(
                        text, end, quote, memo
                    ) or _classify_even_quote_suffix(text, end, quote, False, memo)
                    if decision == "close":
                        return (start, end - 3) if end - 3 > start else None
                    if decision == "defer_safe":
                        deferred_safe = end - 3
                        escaped_quote_content = False
                    else:
                        deferred_safe = None
                        escaped_quote_content = True
                    end += 1
                    continue
                if slashes % 4 == 1:
                    decision = _classify_even_quote_suffix(
                        text, end, quote, False, memo
                    )
                    if decision != "content":
                        if deferred_safe is not None:
                            return (start, deferred_safe)
                        end = run_start
                        break
                deferred_safe = None
                escaped_quote_content = True
                end += 1
                continue
            if slashes % 2 == 1:
                end += 1
                continue
            continue
        if ch == quote:
            deferred_safe = None
            break
        if not escaped_quote_content and not _is_oauth_value_char(ch):
            break
        end += 1
    final_end = deferred_safe if deferred_safe is not None else end
    return (start, final_end) if final_end > start else None


def _oauth_value_span_unquoted(
    text: str,
    start: int,
    query_field: bool,
    chain_mode: str,
    memo: _AnchorScanMemo,
) -> tuple[int, int] | None:
    n = len(text)
    end = start
    deferred_safe: int | None = None
    while end < n:
        ch = text[end]
        if ch in "\r\n":
            break
        if ch == "\\":
            run_start = end
            while end < n and text[end] == "\\":
                end += 1
            slashes = end - run_start
            if end >= n:
                end = n - 1 if slashes % 2 == 1 else n
                break
            nxt = text[end]
            if nxt in "\"'":
                if slashes % 2 == 1:
                    end -= 1
                    break
                decision = _classify_even_quote_suffix(
                    text, end, nxt, query_field, memo.quote_closer
                )
                if decision == "close":
                    deferred_safe = None
                    break
                if decision == "defer_safe":
                    quote_pos = end
                    end += 1
                    if (
                        memo.quote_closer.next_plain_quote_before_eol(text, end, nxt)
                        is not None
                    ):
                        # A later plain quote proves this even-run quote is
                        # inner content; mask it and leave the safe suffix.
                        deferred_safe = end
                        break
                    deferred_safe = quote_pos
                    continue
                end += 1
                continue
            if slashes % 2 == 1:
                if text[end] in "\r\n":
                    end -= 1
                    break
                end += 1
            continue
        if (
            _oauth_anchor_chain_start(
                text, end, chain_mode, query_field, memo
            )
            is not None
        ):
            break
        if not _is_oauth_value_char(ch):
            break
        end += 1
    final_end = deferred_safe if deferred_safe is not None else end
    return (start, final_end) if final_end > start else None


def _oauth_value_span_quoted(
    text: str,
    start: int,
    quote: str,
    query_field: bool,
    memo: _QuoteCloserMemo,
) -> tuple[int, int] | None:
    n = len(text)
    end = start
    deferred_safe: int | None = None
    escaped_quote_content = False
    while end < n:
        ch = text[end]
        if ch in "\r\n":
            break
        if ch == "\\":
            run_start = end
            while end < n and text[end] == "\\":
                end += 1
            slashes = end - run_start
            if end >= n:
                end = n - 1 if slashes % 2 == 1 else n
                break
            nxt = text[end]
            if nxt == quote:
                if slashes % 2 == 1:
                    escaped_quote_content = True
                    end += 1
                    continue
                if text[end + 1 : end + 2] == quote and (
                    end + 2 >= n or text[end + 2] in "\r\n"
                ):
                    deferred_safe = None
                    break
                decision = _classify_even_quote_suffix(
                    text, end, quote, query_field, memo
                )
                if decision == "close":
                    deferred_safe = None
                    break
                if decision == "defer_safe":
                    deferred_safe = end
                    escaped_quote_content = False
                else:
                    escaped_quote_content = True
                end += 1
                continue
            if slashes % 2 == 1:
                if text[end] in "\r\n":
                    end += 1
                    continue
                end += 1
            continue
        if ch == quote:
            deferred_safe = None
            break
        if not escaped_quote_content and not _is_oauth_value_char(ch):
            break
        end += 1
    final_end = deferred_safe if deferred_safe is not None else end
    return (start, final_end) if final_end > start else None


def _oauth_value_span_escaped(
    text: str,
    start: int,
    quote: str,
    query_field: bool,
    enclosed: bool,
    chain_mode: str,
    memo: _AnchorScanMemo,
    anchors: _PreservedAnchors = _ANCHORS_NONE,
) -> tuple[int, int, bool] | None:
    n = len(text)
    end = start
    structural_close: int | None = None
    escaped_quote_content = False
    fail_closed = False
    candidate_closed = False
    while end < n:
        ch = text[end]
        if ch in "\r\n":
            break
        if fail_closed:
            if ch == "\\":
                run_start = end
                while end < n and text[end] == "\\":
                    end += 1
                if (
                    end < n
                    and text[end] == quote
                    and (end - run_start) % 4 == 1
                    and text[end + 1 : end + 2] == quote
                    and (
                        end + 2 >= n
                        or text[end + 2] in "\r\n"
                        or _is_json_outer_quote_closer(
                            text, end + 1, memo.quote_closer
                        )
                    )
                ):
                    end -= 1
                    break
                continue
            if ch == quote and (
                end + 1 >= n
                or text[end + 1] in "\r\n"
                or _is_json_outer_quote_closer(text, end, memo.quote_closer)
            ):
                break
            end += 1
            continue
        if structural_close is not None and ch in " \t,;&":
            nxt = _skip_hspace(text, end if ch in " \t" else end + 1)
            if nxt >= n or text[nxt] in "\r\n":
                return (start, structural_close, False)
            if _is_non_anchor_logfmt_field_at(text, nxt):
                end = nxt
                continue
            structural_close = None
            candidate_closed = True
            fail_closed = True
            continue
        if structural_close is not None and ch in "}])":
            quote_pos = structural_close + 1
            if end > quote_pos + 1:
                # A deferred logfmt suffix reached a structural closer that
                # belongs to the suffix, not the earlier escaped quote.
                # Advance forward from `end` and accept only a clean boundary.
                nxt = end
                while nxt < n and text[nxt] in "}])":
                    nxt += 1
                nxt = _skip_hspace(text, nxt)
                clean = False
                if nxt >= n or text[nxt] in "\r\n":
                    clean = True
                elif text[nxt] == quote:
                    clean = (
                        _classify_even_quote_suffix_with_following_key(
                            text,
                            nxt,
                            quote,
                            query_field,
                            not enclosed,
                            memo.quote_closer,
                        )
                        == "close"
                    )
                elif text[nxt] == ",":
                    following = _skip_hspace(text, nxt + 1)
                    clean = _is_complete_following_quoted_key_at_quote_frame(
                        text,
                        following,
                        query_field,
                        not enclosed,
                        memo.quote_closer,
                    ) or _is_non_anchor_logfmt_field_at(text, following)
                else:
                    clean = _is_non_anchor_logfmt_field_at(text, nxt)
                if clean:
                    return (start, structural_close, False)
                structural_close = None
                candidate_closed = True
                fail_closed = True
                continue
            next = quote_pos + 1
            while next < n and text[next] in "}])":
                next += 1
            next = _skip_hspace(text, next)
            if next < n and text[next] == quote:
                assert next > end
                end = next
                continue
            decision = _classify_even_quote_suffix_with_following_key(
                text,
                quote_pos,
                quote,
                query_field,
                not enclosed,
                memo.quote_closer,
            )
            if decision == "close":
                return (start, structural_close, False)
            if decision == "defer_safe":
                assert next > end
                end = next
                continue
            structural_close = None
            candidate_closed = True
            fail_closed = True
            continue
        if structural_close is not None and ch in "\"'":
            decision = _classify_even_quote_suffix_with_following_key(
                text, end, ch, query_field, not enclosed, memo.quote_closer
            )
            if decision == "close":
                return (start, structural_close, False)
            if decision == "content":
                structural_close = None
                candidate_closed = True
                fail_closed = True
            end += 1
            continue
        if structural_close is not None and ch == "\\":
            structural_close = None
            candidate_closed = True
            fail_closed = True
            continue
        if ch == "\\":
            run_start = end
            while end < n and text[end] == "\\":
                end += 1
            slashes = end - run_start
            if end >= n:
                end = n - 1 if slashes % 2 == 1 else n
                break
            nxt = text[end]
            if nxt == quote:
                rem = slashes % 4
                if (
                    _oauth_anchor_chain_start(
                        text, end + 1, chain_mode, query_field, memo, anchors
                    )
                    is not None
                ):
                    structural_close = None
                    end -= 1
                    break
                if rem == 1 and slashes == 1:
                    structural_close = None
                    if _escaped_quote_is_closing(text, end + 1):
                        if end - 1 <= start:
                            return None
                        decision = _classify_even_quote_suffix_with_following_key(
                            text,
                            end,
                            quote,
                            query_field,
                            not enclosed,
                            memo.quote_closer,
                        )
                        if (
                            enclosed
                            and decision == "content"
                            and text[end + 1 : end + 2] in (" ", "\t")
                        ):
                            next = _skip_hspace(text, end + 1)
                            if _is_complete_following_quoted_key_at_quote_frame(
                                text,
                                next,
                                query_field,
                                False,
                                memo.quote_closer,
                            ):
                                decision = "close"
                        if text[end + 1 : end + 2] in ("\"", "'"):
                            decision = _classify_even_quote_suffix_with_following_key(
                                text,
                                end + 1,
                                text[end + 1],
                                query_field,
                                not enclosed,
                                memo.quote_closer,
                            )
                            if decision == "content":
                                candidate_closed = True
                                fail_closed = True
                                end += 1
                                continue
                        if decision == "close":
                            end -= 1
                            break
                        if decision == "defer_safe":
                            structural_close = end - 1
                            escaped_quote_content = False
                        else:
                            candidate_closed = True
                            escaped_quote_content = True
                        end += 1
                        continue
                    if text[end + 1 : end + 2] in ("}", "]", ")"):
                        structural_close = end - 1
                        escaped_quote_content = False
                    else:
                        candidate_closed = True
                        escaped_quote_content = True
                    end += 1
                    continue
                if rem == 1:
                    decision = _classify_even_quote_suffix(
                        text, end, quote, query_field, memo.quote_closer
                    )
                    if decision != "content":
                        structural_close = None
                        end -= 1
                        break
                    candidate_closed = True
                    if text[end + 1 : end + 2] in ("}", "]", ")"):
                        structural_close = end - 1
                        escaped_quote_content = False
                    else:
                        structural_close = None
                        escaped_quote_content = True
                    end += 1
                    continue
                if rem == 3:
                    decision = _classify_even_quote_suffix(
                        text, end, quote, query_field, memo.quote_closer
                    )
                    if decision == "close":
                        structural_close = None
                        end -= 1
                        break
                    structural_close = end - 1 if decision == "defer_safe" else None
                    escaped_quote_content = decision == "content"
                    end += 1
                    continue
                structural_close = None
                decision = _classify_even_quote_suffix(
                    text, end, quote, query_field, memo.quote_closer
                )
                if decision == "close":
                    break
                escaped_quote_content = decision == "content"
                end += 1
                continue
            if slashes % 2 == 1:
                end += 1
            continue
        if ch == quote:
            if (
                escaped_quote_content
                and text[end + 1 : end + 2] not in ("", "\r", "\n")
                and not _is_json_outer_quote_closer(text, end, memo.quote_closer)
            ):
                # The plain quote is malformed content after an inner escaped
                # quote, not a proven outer closer.
                candidate_closed = True
                fail_closed = True
                end += 1
                continue
            break
        if not escaped_quote_content and not _is_oauth_value_char(ch):
            break
        end += 1
    final_end = end if fail_closed or structural_close is None else structural_close
    return (start, final_end, candidate_closed) if final_end > start else None


def _oauth_value_span_double_escaped(
    text: str,
    start: int,
    quote: str,
    enclosed: bool,
    query_field: bool,
    chain_mode: str,
    memo: _AnchorScanMemo,
) -> tuple[int, int] | None:
    n = len(text)
    cur = start + 3
    deferred_safe: int | None = None
    fail_closed = False
    while cur < n:
        ch = text[cur]
        if ch in "\r\n":
            end = cur if fail_closed or deferred_safe is None else deferred_safe
            return (start, end) if end > start else None
        if fail_closed:
            cur += 1
            continue
        if not enclosed and deferred_safe is not None and ch in " \t,;&":
            nxt = _skip_hspace(text, cur if ch in " \t" else cur + 1)
            if nxt >= n or text[nxt] in "\r\n":
                return (start, deferred_safe)
            if _is_non_anchor_logfmt_field_at(text, nxt):
                cur = nxt
                continue
            deferred_safe = None
            fail_closed = True
            continue
        if not enclosed and deferred_safe is not None and ch in "\"'":
            # A plain quote that closes the enclosing JSON object proves the
            # deferred canonical closer was the frame end, so keep the clean
            # suffix and stop before the outer quote. Any other quote leaves
            # the suffix ambiguous and fails closed through the line.
            if (
                ch == quote
                and _classify_even_quote_suffix_with_following_key(
                    text, cur, quote, False, True, memo.quote_closer
                )
                == "close"
            ):
                return (start, deferred_safe)
            deferred_safe = None
            fail_closed = True
            continue
        if not enclosed and deferred_safe is not None and ch == "\\":
            deferred_safe = None
            fail_closed = True
            continue
        if ch == "\\":
            run_start = cur
            while cur < n and text[cur] == "\\":
                cur += 1
            slashes = cur - run_start
            if cur >= n:
                return (start, n)
            nxt = text[cur]
            if nxt == quote:
                rem = slashes % 8
                if (
                    _oauth_anchor_chain_start(
                        text, cur + 1, chain_mode, query_field, memo
                    )
                    is not None
                ):
                    end = cur + 1 if rem == 2 else cur
                    return (start, end) if end > start else None
                if rem == 6:
                    cur += 1
                    continue
                if enclosed:
                    if (
                        rem != 2
                        and slashes % 2 == 0
                        and _classify_even_quote_suffix_with_following_key(
                            text, cur, quote, False, True, memo.quote_closer
                        )
                        == "close"
                    ):
                        return (start, cur)
                    cur += 1
                    continue
                decision = _classify_even_quote_suffix_with_following_key(
                    text, cur, quote, False, True, memo.quote_closer
                )
                if rem == 2:
                    if decision == "close":
                        return (start, cur + 1)
                    if decision == "defer_safe":
                        deferred_safe = cur + 1
                    cur += 1
                    continue
                if slashes % 2 == 0 and decision == "close":
                    return (start, cur)
                cur += 1
                continue
            continue
        if ch == quote:
            if (
                enclosed
                or (
                    _oauth_anchor_chain_start(
                        text, cur + 1, chain_mode, query_field, memo
                    )
                    is not None
                )
                or _classify_even_quote_suffix_with_following_key(
                    text, cur, quote, False, True, memo.quote_closer
                )
                == "close"
            ):
                return (start, cur) if cur > start else None
            fail_closed = True
            cur += 1
            continue
        cur += 1
    end = n if fail_closed or deferred_safe is None else deferred_safe
    return (start, end) if end > start else None


def _oauth_key_start_ci(text: str, name_end: int, floor: int) -> int | None:
    for name in _OAUTH_KEY_NAMES:
        cand = name_end - len(name)
        if cand < floor:
            continue
        segment = text[cand:name_end]
        if segment.isascii():
            if segment.lower() == name.lower():
                return cand
        elif re.fullmatch(re.escape(name), segment, re.IGNORECASE):
            return cand
    return None


def _oauth_tokens_mask(text: str, anchors: _PreservedAnchors) -> str:
    """Mask OAuth credential parameters, honoring escaped line-break/tab
    boundaries (`\\n`, `\\r`, `\\t` with odd backslash parity) via
    `_auth_word_left_boundary_ok`."""
    n = len(text)
    spans: list[tuple[int, int]] = []
    cursor = 0
    memo = _AnchorScanMemo()
    for delim in range(n):
        ch = text[delim]
        if ch not in "=:" or delim < cursor:
            continue
        name_end = delim
        while name_end > cursor and text[name_end - 1] in " \t":
            name_end -= 1
        frame_before = _quote_frame_before(text, name_end, cursor)
        if frame_before is not None:
            name_end -= frame_before[1]
        while name_end > cursor and text[name_end - 1] in " \t":
            name_end -= 1
        name_start = _oauth_key_start_ci(text, name_end, cursor)
        if name_start is None:
            continue
        if not _auth_word_left_boundary_ok(text, name_start):
            continue
        frame, i = _oauth_value_frame_after(text, delim)
        before_name = name_start
        while before_name > cursor and text[before_name - 1] in " \t":
            before_name -= 1
        frame_enclosed = False
        if frame[0] == "double_escaped_quoted":
            value_frame_before = _quote_frame_before(text, i, cursor)
            name_frame_before = _quote_frame_before(text, before_name, cursor)
            frame_enclosed = (
                value_frame_before is not None
                and not value_frame_before[0][0]
                and value_frame_before[0][1] == frame[1]
            ) or (
                name_frame_before is not None
                and not name_frame_before[0][0]
                and name_frame_before[0][1] == frame[1]
            )
        elif frame[0] == "escaped_quoted":
            name_frame_before = _quote_frame_before(text, before_name, cursor)
            frame_enclosed = (
                name_frame_before is not None
                and name_frame_before[0][0]
                and name_frame_before[0][1] == frame[1]
            )
        chain_mode = "active" if frame[0] == "escaped_quoted" else "standalone"
        span = _oauth_value_span(
            text, i, frame, ch == "=", frame_enclosed, chain_mode, memo, anchors
        )
        if span is None:
            continue
        spans.append((span[0], span[1]))
        cursor = span[1]
    spans = _except_correlation_tokens(text, spans)
    if not spans:
        return text
    return _splice_spans(text, spans)


def _is_presigned_token_right_boundary(text: str, end: int) -> bool:
    """Whether a token ends at a structural boundary, not glued payload."""
    return end >= len(text) or (
        text[end] not in _PRESIGNED_SIG_VALUE_CHARS and text[end] not in "~."
    )


def _mask_presigned_value(m: re.Match[str]) -> str:
    """One presigned-signature match's replacement. The signature class is
    narrower than a token (it stops at the `~`), so the token has to be probed
    at the value start; when one holds there at a structural right boundary,
    the match is left verbatim rather than corrupted to `***~<digest>`. A glued
    suffix is ordinary signature payload and masks."""
    start = m.start(2)
    text = m.string
    end = _correlation_token_end(text, start)
    if end is not None and _is_presigned_token_right_boundary(text, end):
        return m.group(0)
    return m.group(1) + "***"


def _secret_backslash_run_before(s: str, at: int) -> int:
    run = 0
    while run < at and s[at - 1 - run] == "\\":
        run += 1
    return run


def _secret_escape_ends_before(s: str, i: int) -> bool:
    """Char-space twin of pii_impl::escape_ends_before: the key-charset
    char at ``i - 1`` ends a complete escape sequence (%XX, \\uXXXX,
    \\UHHHHHHHH, \\xHH with an odd pinned backslash run, \\NNN octal with
    maximal munch, or any byte after an odd backslash run)."""
    if i >= 3 and s[i - 3] == "%" and s[i - 2] in _SECRET_HEX and s[i - 1] in _SECRET_HEX:
        return True
    if (
        i >= 6
        and s[i - 6] == "\\"
        and s[i - 5] == "u"
        and s[i - 4] in _SECRET_HEX
        and s[i - 3] in _SECRET_HEX
        and s[i - 2] in _SECRET_HEX
        and s[i - 1] in _SECRET_HEX
    ):
        return True
    if i >= 10 and s[i - 10] == "\\" and s[i - 9] == "U" and all(
        c in _SECRET_HEX for c in s[i - 8 : i]
    ):
        return True
    if (
        i >= 4
        and s[i - 4] == "\\"
        and s[i - 3] == "x"
        and s[i - 2] in _SECRET_HEX
        and s[i - 1] in _SECRET_HEX
        and _secret_backslash_run_before(s, i - 3) % 2 == 1
    ):
        return True
    digits = 0
    # Four digits already prove maximal-munch refusal; do not rescan the run.
    while digits < i and digits <= 3 and s[i - 1 - digits] in _SECRET_OCTAL:
        digits += 1
    if (
        1 <= digits <= 3
        and digits < i
        and s[i - 1 - digits] == "\\"
        and _secret_backslash_run_before(s, i - digits) % 2 == 1
    ):
        return True
    return i >= 2 and _secret_backslash_run_before(s, i - 1) % 2 == 1


def _secret_ansi_csi_ends_before(s: str, i: int) -> bool:
    """Char-space twin of pii_impl::ansi_csi_ends_before: ``ESC [`` params
    final, the final byte U+0040..U+007E."""
    if not ("@" <= s[i - 1] <= "~"):
        return False
    j = i - 1
    while j > 0 and " " <= s[j - 1] <= "?":
        j -= 1
    return j >= 2 and s[j - 1] == "[" and s[j - 2] == "\x1b"


def _secret_pem_begin_head_at(s: str, i: int) -> bool:
    """Char-space twin of pii_impl::pem_begin_head_at: any `-----BEGIN `
    literal is a clean boundary past the word-glue rule (a previous
    block's close armor, a shared close, a vendor token's tail — one
    class)."""
    return s.startswith("-----BEGIN ", i)


def _secret_pem_label_at(s: str, i: int) -> tuple[tuple[int, int], int] | None:
    """The PEM label grammar: zero or more `word` runs single-space
    separated, closed by ` PRIVATE KEY-----` or ` PRIVATE KEY BLOCK-----`,
    terminator-first (the words are maximal before the close). The
    zero-word spelling is RFC 7468 section 4's PKCS#8 `PRIVATE KEY` label,
    whose head has no separating space. Returns the words' span and the
    index past the close, or None."""
    start = i
    if s.startswith("PRIVATE KEY-----", i):
        return ((i, i), i + len("PRIVATE KEY-----"))
    # `PRIVATE KEY BLOCK` is not a second zero-word spelling: the PGP
    # label still needs its algorithm word below.
    while True:
        j = i
        while j < len(s) and s[j] in _SECRET_PEM_WORD:
            j += 1
        if j == i:
            return None  # an empty word: a leading or double space
        if s.startswith(" PRIVATE KEY BLOCK-----", j):
            return ((start, j), j + len(" PRIVATE KEY BLOCK-----"))
        if s.startswith(" PRIVATE KEY-----", j):
            return ((start, j), j + len(" PRIVATE KEY-----"))
        if j < len(s) and s[j] == " ":
            i = j + 1  # exactly one single space into the next word
            continue
        return None


def _secret_pem_match_at(s: str, start: int, *, truncated: bool = False) -> int | None:
    """The PEM block span at ``start``: BEGIN label, then the FIRST
    `-----END ` whose label parses AND spells the same words (a
    mismatched or unparseable END is skipped, not fatal). ``truncated`` is
    the `pem_key_truncated` lane: a parseable BEGIN header with no
    matching END redacts through end of text."""
    open_head = "-----BEGIN "
    if not s.startswith(open_head, start):
        return None
    begin_label = _secret_pem_label_at(s, start + len(open_head))
    if begin_label is None:
        return None
    (wstart, wend), k = begin_label
    end_head = "-----END "
    while k + len(end_head) <= len(s):
        if s.startswith(end_head, k):
            end_label = _secret_pem_label_at(s, k + len(end_head))
            if end_label is not None and s[end_label[0][0] : end_label[0][1]] == (
                s[wstart:wend]
            ):
                return end_label[1]
        k += 1
    return len(s) if truncated else None


_BACKSLASH = 0x5C  # b"\\"[0], the parity byte the whole escape question turns on


def reference_find_unescaped(haystack: bytes, needle: bytes) -> int:
    """The escape-parity oracle (the ``reference_find_patterns`` shape): a
    brute-force backward parity walk, pure-Python ``bytes`` operations only,
    independent of every implementation detail on the tors side (memmem
    engine, resume arithmetic). An occurrence of ``needle``
    at offset ``i`` counts only when the maximal run of backslashes
    immediately before ``i`` has even length (0 is even: an occurrence at
    offset 0 is live); a rejected hit advances the scan one byte past the
    hit, not past the whole match, so self-overlapping needles stay correct;
    no live occurrence answers ``-1`` (``bytes.find``'s sentinel).

    This is also the manual parity loop the wall cells race: the hand-rolled
    expression a consumer writes today (find the needle in the raw bytes,
    count the backslash run before each hit), the exact algorithm this
    crate verified against a re-parse walk before lifting it here."""
    pos = 0
    while True:
        hit = haystack.find(needle, pos)
        if hit == -1:
            return -1
        run = 0
        j = hit - 1
        while j >= 0 and haystack[j] == _BACKSLASH:
            run += 1
            j -= 1
        if run % 2 == 0:
            return hit
        pos = hit + 1


_OPCODE_TAGS = frozenset({"equal", "replace", "delete", "insert"})


# --- scrub_pii: the contact-rules scrub oracle -------------------------------------
#
# The quoted-pin oracle for ``tors.scrub_pii``: a private consumer's
# telemetry-safety module, transcribed here as pure Python with the digest
# salt parameterized. The transcription is the contract: the two pattern
# shapes and both token fields are quoted as literals, never paraphrased —
# this file is the contract ``tests/test_scrub_pii.py`` and
# ``tests/test_scrub_pii_parity.py`` differentially pin tors against. The
# UCD note: 16.0.0 is the UCD CPython's `re` digit class matches on; the
# Rust Nd tables pin the same UCD (see TestOracleUcd in the parity file —
# a Unicode bump on either side invalidates the parity lanes' shared
# premise). The token digests are UNSALTED at ``salt=""``, so a consumer
# migrating from a salt-free spelling keeps every stored token by passing
# ``salt=""``; tors's own default (``SCRUB_PII_DEFAULT_SALT`` below) is a
# different, documented constant, so default-salt tokens differ by design.

SCRUB_PII_DEFAULT_SALT = "tors/scrub_pii/v1"
"""tors's documented default digest salt (mirrors ``pii_impl::DEFAULT_SALT``;
the salt=None differential lane pins the two literals equal). A fixed,
non-secret domain-separation tag, frozen: changing it would silently change
every deployment's token values."""

# The UCD pin: the transcription's regex digit classes and the Rust Nd
# tables must read the same Unicode release (see TestOracleUcd).
SCRUB_PII_ORACLE_UCD = "16.0.0"

_SCRUB_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_SCRUB_PHONE_RE = re.compile(r"\+\d[\d\-. ()]{6,}\d")

_SCRUB_TOKEN_HEX = 12

# The zoo pieces the scrub gates compose from (tests/test_scrub_pii.py's
# edge battery pins each shape literally; tests/test_scrub_pii_parity.py's
# corpus and hypothesis lanes compose them structurally): representative
# email spellings, phone spellings, and the separators real error excerpts
# put between them.
SCRUB_PII_EMAILS: tuple[str, ...] = (
    "fungai.chetima@example.com",
    "ada+tag@azx.io",
    "ada@azx.test",
    "a@b.co",
    "A@B.CO",
    "a%b@x.co",
    "a_b@x.co",
    "xxa@b.co",
    "a@b.co.uk",
    "a@.b.co",
    "a@b..co",
)
SCRUB_PII_PHONES: tuple[str, ...] = (
    "+14155552671",
    "+1 (415) 555-2671",
    "+1 415 555 2671",
    "+4712345678",
    "+44 20 7946 0958",
    "+12345678",
)
SCRUB_PII_SEPARATORS: tuple[str, ...] = (" ", ", ", "\n", " - ", " | ", "")


def _scrub_digest(value: str, salt: str) -> str:
    """The token digest: ``sha256(salt + value)`` truncated to 12 hex chars.
    ``salt=""`` is the source chain's unsalted digest exactly (the
    concatenation is why: an empty salt leaves the value alone)."""
    return hashlib.sha256((salt + value).encode("utf-8")).hexdigest()[:_SCRUB_TOKEN_HEX]


def _scrub_email_token(value: str, salt: str) -> str:
    """An email address as it may appear in a log line: ``@domain~digest``.
    The domain (the non-identifying half an operator reasons about) plus a
    digest of the whole address. A degenerate value with no ``@``, no local
    part, or no domain gets the digest alone (the whole string is then the
    local part, and echoing it would be the leak this exists to prevent)."""
    local, sep, domain = value.rpartition("@")
    if not sep or not local or not domain:
        return f"~{_scrub_digest(value, salt)}"
    return f"@{domain}~{_scrub_digest(value, salt)}"


def _scrub_phone_token(value: str, salt: str) -> str:
    """A phone number as it may appear in a log line: ``prefix~digest``. The
    prefix is the first three CODE POINTS of the value, emitted only when it
    starts with ``+`` (a canonical E.164, where those three are the country
    code — coarse, operational, non-identifying); any other spelling gets the
    digest alone."""
    if value.startswith("+"):
        return f"{value[:3]}~{_scrub_digest(value, salt)}"
    return f"~{_scrub_digest(value, salt)}"


def reference_scrub_pii(
    text: str,
    rules: list[str] | tuple[str, ...] | None = None,
    *,
    salt: str | None = None,
) -> str:
    """The scrub oracle: replace contact material inside free text with the
    tokens above. ``rules=None`` applies both rules in the canonical order —
    the email substitution over the whole string FIRST, then the phone
    substitution over its result (each exactly once, no cascade) — because an
    email's local part may contain the ``+``-led digit runs the phone rule
    would otherwise eat. ``rules`` restricts to a subset (``[]`` is the
    identity). ``salt=None`` is tors's documented default constant."""
    effective_salt = SCRUB_PII_DEFAULT_SALT if salt is None else salt
    wanted = {"contact_email", "contact_phone"} if rules is None else set(rules)
    scrubbed = text
    if "contact_email" in wanted:
        scrubbed = _SCRUB_EMAIL_RE.sub(
            lambda m: _scrub_email_token(m.group(0), effective_salt), scrubbed
        )
    if "contact_phone" in wanted:
        scrubbed = _SCRUB_PHONE_RE.sub(
            lambda m: _scrub_phone_token(m.group(0), effective_salt), scrubbed
        )
    return scrubbed


def assert_opcodes_are_valid(
    a: str | list[str],
    b: str | list[str],
    ops: list[tuple[str, int, int, int, int]],
) -> None:
    """The difflib-shape structural contract for an opcode list over any token
    sequence: ``a``/``b`` are the operands as sequences (a ``str`` for the
    character-level diff, a ``list[str]`` of lines for the line-level one;
    slicing and concatenation work identically for both): ranges monotone,
    contiguous and covering both sides, the tag set, difflib's alternation
    shape (never two non-equal ops adjacent), per-tag nonemptiness, equal ops
    carrying equal-length equal-content ranges, and full reconstruction of
    both operands from the ops."""
    rebuilt_a: list[str] = []
    rebuilt_b: list[str] = []
    prev_i = 0
    prev_j = 0
    prev_equal: bool | None = None
    for op in ops:
        tag, i1, i2, j1, j2 = op
        assert tag in _OPCODE_TAGS, f"tag {tag!r} outside the difflib set"
        assert len(op) == 5, f"opcode is not a 5-tuple: {op!r}"
        assert (i1, j1) == (prev_i, prev_j), f"ranges not contiguous: {op!r} after {prev_i, prev_j}"
        is_equal = tag == "equal"
        assert prev_equal is None or prev_equal != is_equal, (
            f"tags do not alternate equal/non-equal around {op!r} (difflib's shape)"
        )
        if is_equal:
            assert i1 < i2 and j1 < j2, f"empty equal op: {op!r}"
            assert i2 - i1 == j2 - j1, f"equal op with differing side lengths: {op!r}"
            assert a[i1:i2] == b[j1:j2], f"equal op with unequal content: {op!r}"
            rebuilt_a.append(a[i1:i2])
            rebuilt_b.append(b[j1:j2])
        elif tag == "delete":
            assert i1 < i2, f"empty delete op: {op!r}"
            rebuilt_a.append(a[i1:i2])
        elif tag == "insert":
            assert j1 < j2, f"empty insert op: {op!r}"
            rebuilt_b.append(b[j1:j2])
        else:
            assert i1 < i2 and j1 < j2, f"empty replace op: {op!r}"
            rebuilt_a.append(a[i1:i2])
            rebuilt_b.append(b[j1:j2])
        prev_i, prev_j, prev_equal = i2, j2, is_equal
    assert prev_i == len(a) and prev_j == len(b), "ranges do not cover both sides"
    assert _joined(rebuilt_a, a), "opcodes do not reconstruct a"
    assert _joined(rebuilt_b, b), "opcodes do not reconstruct b"


def _joined(parts: list[str], whole: str | list[str]) -> bool:
    """Reconstruction check that works for both token shapes: char-level
    (parts join to the whole string) and line-level (parts join to the whole
    lines list; a list operand's slices are themselves lists, so the parts
    are flattened one level first)."""
    if isinstance(whole, str):
        return "".join(parts) == whole
    flattened = [token for part in parts for token in (part if isinstance(part, list) else [part])]
    return flattened == list(whole)


# --- MinHash oracle --------------------------------------------------------------------
#
# The pure-Python MinHash oracle for tests/test_minhash.py: the same token
# stream, the same shingle construction, the same shingle hash, and the same
# permutation arithmetic as ``tors.minhash_signature``, each transcribed from
# the pinned contract in ``src/minhash_impl.rs``'s module docs, so agreement
# between the two is evidence about that contract, not a shared bug.
#
# The deliberate non-self-containment, named here: the Unicode primitives come
# from tors rather than a pure Python reimplementation -- ``tors.word_bounds``
# for the UAX #29 segmentation (no stdlib spelling exists, and hand-deriving it
# would duplicate the unicode-segmentation tables) and ``apply_pipeline`` for
# the lowercase fold (an interpreter-side fold would compare two different
# UCDs; the module docstring's division of labour). Each primitive carries its
# own independent gate -- tests/test_segmentation.py for segmentation,
# tests/test_parity.py's exhaustive case-folding and normalization pins for the
# tables -- so what this oracle pins is everything DOWNSTREAM: the
# whitespace-segment skip, shingle framing, the XXH64 shingle hash, and the
# whole SplitMix64-to-affine permutation pipeline.

# The Mersenne prime the affine permutations live over: h_i(x) = (a_i * x +
# b_i) mod p, p = 2^61 - 1, the standard MinHash field.
_MINHASH_MERSENNE = (1 << 61) - 1
# The u64 MAX sentinel: every element of the empty-shingle-set signature
# (empty text, or fewer tokens than shingle_size).
_MINHASH_EMPTY = (1 << 64) - 1
# The shingle framing: NOT a U+001F join. UAX #29 WB4 (ignore
# Extend/Format/ZWJ) glues a following combining mark, ZWJ, or SOFT HYPHEN
# onto U+001F, so the token stream holds tokens like "\x1f\u0301" and no
# separator join over it is injective. The frame is the injective
# length-prefixed spelling ``LE64(n) || (LE64(len) || bytes)*`` the Rust
# core hashes (``src/minhash_impl.rs``), transcribed here byte for byte.
def _minhash_frame(window: list[str]) -> bytes:
    import struct

    out = struct.pack("<Q", len(window))
    for token in window:
        raw = token.encode("utf-8")
        out += struct.pack("<Q", len(raw)) + raw
    return out

# SplitMix64 (Steele/Marsaglia's fixed arithmetic, the standard
# fixture-grade 64-bit generator): the state advance and mixer constants.
_SPLITMIX64_GAMMA = 0x9E3779B97F4A7C15
_SPLITMIX64_M1 = 0xBF58476D1CE4E5B9
_SPLITMIX64_M2 = 0x94D049BB133111EB

# The Unicode White_Space property's exact 25 codepoints: Rust's
# ``char::is_whitespace`` (the skip the Rust tokenizer applies), NOT
# ``str.isspace``/``str.strip`` -- Python's own space predicate also counts
# U+001C..U+001F, which Rust keeps as real word tokens.
_WHITESPACE = frozenset(
    chr(cp)
    for cp in (
        list(range(0x0009, 0x000E))  # TAB LF VT FF CR
        + [0x0020, 0x0085, 0x00A0, 0x1680]
        + list(range(0x2000, 0x200B))
        + [0x2028, 0x2029, 0x202F, 0x205F, 0x3000]
    )
)


def reference_minhash_tokens(text: str) -> list[str]:
    """The token stream ``minhash_signature`` shingles: ``tors.word_bounds``
    segments, segments made entirely of White_Space codepoints skipped
    (Rust's ``char::is_whitespace`` set, the module comment's parity note),
    each lowercased with Rust's contextual ``str::to_lowercase`` -- the exact
    call ``tokenize_impl::normalized_word_tokens_stream`` makes -- batched
    into one ``tors.apply_pipeline(..., lowercase=True)`` call per document.

    The lowercasing is delegated deliberately, exactly as the UAX #29
    segmentation above already is: tors rides the Rust toolchain's ``std``
    case tables, the interpreter's ``str.lower`` rides ``unicodedata``, and
    the two legitimately disagree wherever one side has not caught up with
    the other's UCD (measured on all 1,112,064 non-surrogate codepoints:
    20-75 single-character divergences across CPython 3.12-3.15 against
    ``rustc`` 1.100, plus the contextual ``U+0295`` UCD-17.0 ``Cased``
    reclassification that moves Greek Final_Sigma). That is a Unicode-table
    question, not the algorithmic one this oracle answers, and
    ``tests/test_parity.py`` pins the tables exhaustively instead."""
    import tors

    segments = [
        text[start:end]
        for start, end in tors.word_bounds(text)
        if not all(ch in _WHITESPACE for ch in text[start:end])
    ]
    return tors.apply_pipeline(segments, lowercase=True)


def reference_char_fold(text: str) -> str:
    """The matching form shared by ``grounding_impl`` and ``near_dup_impl``
    (``matching_fold_impl::matching_fold``): every character lowercased
    independently (Rust's ``char::to_lowercase``, so no Greek Final_Sigma
    context rule -- NEVER ``str.lower`` on the whole string), then NFC.

    Both halves ride tors: one ``apply_pipeline(..., lowercase=True)`` call
    over the character list yields the per-character fold (a one-character
    text has no preceding cased letter, so ``str::to_lowercase`` reduces
    exactly to ``char::to_lowercase``), and ``tors.nfc`` is the crate-pinned
    ``unicode-normalization`` table. See ``reference_minhash_tokens`` for why
    the interpreter's own ``str.lower`` / ``unicodedata.normalize`` are the
    wrong side of this boundary."""
    import tors

    lowered = "".join(tors.apply_pipeline(list(text), lowercase=True))
    return tors.nfc(lowered)


def _splitmix64(state: int) -> tuple[int, int]:
    """One SplitMix64 step: ``(state', output)`` -- advance the state by the
    golden-ratio gamma mod 2^64, then mix a copy of the new state (xorshift
    twice through the two mixer constants, final xorshift-right)."""
    state = (state + _SPLITMIX64_GAMMA) & _U64_MASK
    z = state
    z = ((z ^ (z >> 30)) * _SPLITMIX64_M1) & _U64_MASK
    z = ((z ^ (z >> 27)) * _SPLITMIX64_M2) & _U64_MASK
    z = z ^ (z >> 31)
    return state, z


def reference_minhash_coefficients(num_perm: int, seed: int) -> list[tuple[int, int]]:
    """The ``(a_i, b_i)`` pairs, the pinned derivation: a SplitMix64 stream
    seeded with ``seed`` reduced mod 2^64 (two's complement for negatives),
    two draws per permutation -- ``a_i`` first, in ``[1, 2^61 - 2]`` (a zero
    multiplier would collapse the permutation to a constant, so it is
    excluded), then ``b_i`` in ``[0, 2^61 - 2]``. Fixture-grade
    determinism, not crypto: the same arithmetic is pinned in
    ``src/minhash_impl.rs`` and golden-pinned by the test battery."""
    state = seed & _U64_MASK
    pairs: list[tuple[int, int]] = []
    for _ in range(num_perm):
        state, za = _splitmix64(state)
        state, zb = _splitmix64(state)
        a = za % (_MINHASH_MERSENNE - 1) + 1
        b = zb % _MINHASH_MERSENNE
        pairs.append((a, b))
    return pairs


def reference_minhash_signature(
    text: str, *, num_perm: int = 128, shingle_size: int = 3, seed: int = 0
) -> list[int]:
    """The MinHash oracle: ``reference_minhash_tokens``' stream cut into
    consecutive ``shingle_size``-token shingles framed with the injective
    length-prefixed spelling (``_minhash_frame``), each frame hashed with
    XXH64 (seed 0; the pinned ``xxhash`` package wrapping the C reference
    implementation of the same frozen spec twox-hash implements on the
    Rust side), then ``signature[i] = min over shingles of
    (a_i * x + b_i) mod (2^61 - 1)`` over the
    ``reference_minhash_coefficients`` pairs. Fewer tokens than
    ``shingle_size`` (empty text included) is the empty-shingle-set
    convention: every element the u64 MAX sentinel."""
    import xxhash

    tokens = reference_minhash_tokens(text)
    if len(tokens) < shingle_size:
        return [_MINHASH_EMPTY] * num_perm
    coefficients = reference_minhash_coefficients(num_perm, seed)
    signature = [_MINHASH_EMPTY] * num_perm
    for i in range(len(tokens) - shingle_size + 1):
        x = xxhash.xxh64_intdigest(_minhash_frame(tokens[i : i + shingle_size]))
        for j, (a, b) in enumerate(coefficients):
            h = (a * x + b) % _MINHASH_MERSENNE
            if h < signature[j]:
                signature[j] = h
    return signature
# --- The SuperMinHash and weighted (ICWS) oracles -----------------------------------
#
# The two literature engines the minhash family gained, transcribed from the
# same pinned contracts src/minhash_impl.rs documents. Both ride the same
# draw primitive the SplitMix64 oracle above spells (a uniform in (0, 1) from
# the top 53 bits, centered by +0.5 so both endpoints stay unreachable -- the
# one unrepresentable lattice point, the top-53-bits-all-ones tie, snapped to
# the largest float below 1.0 exactly as the Rust uniform_open_from_draw
# snaps it), and
# both key their per-element streams through the crate's one XXH64 contract
# (the length-prefixed little-endian frame, here over u64 words).


def _minhash_u64_frame(rows: list[int]) -> bytes:
    """The u64 row frame: LE64 of the count, then LE64 of each row (the
    framing the band keys and the new engines' stream seeds ride)."""
    return struct.pack("<Q", len(rows)) + b"".join(struct.pack("<Q", row) for row in rows)


def _uniform_open(state: int) -> tuple[int, float]:
    """One uniform in (0, 1) from the SplitMix64 chain: the top 53 bits of
    the draw scaled by 2^-53 and centered by +0.5 half-ulp, so the value is
    strictly between the endpoints (the property the logarithmic draws
    need). The one draw whose centered value is not representable -- the
    top-53-bits-all-ones tie, exact value 1 - 2**-54, which IEEE
    ties-to-even rounds up to 1.0 (where the logarithmic draws are
    infinite) -- snaps to the largest float below 1.0, the same snap
    src/minhash_impl.rs's uniform_open_from_draw makes."""
    state, z = _splitmix64(state)
    u = ((z >> 11) + 0.5) * 2.0**-53
    if u >= 1.0:
        u = 1.0 - 2.0**-53
    return state, u


def _exponential_open(state: int) -> tuple[int, float]:
    """One standard exponential from the chain: the inverse CDF over the
    open uniform, ``-ln(1 - u)``."""
    state, u = _uniform_open(state)
    return state, -math.log(1.0 - u)


def reference_superminhash_signature(
    text: str, *, num_perm: int = 128, shingle_size: int = 3, seed: int = 0
) -> list[int]:
    """The SuperMinHash oracle (Ertl, arXiv 1706.05698, Algorithm 4) over
    ``reference_minhash_tokens``' stream. The distinct shingle hashes sweep
    in ascending order (the pinned deterministic order the order-sensitive
    in-place state needs); each element's stream is XXH64 over the frame
    ``[seed, d]``, advanced by SplitMix64; per while-iteration the draws
    are ``r`` first, then the swap target uniform over ``{j..m-1}``. The
    histogram b (integral parts of the current signature values, the last
    bucket counting values >= m-1) and the frontier a (its maximum nonzero
    index) give the early exit. Signature values are the real numbers
    ``r + j`` in [0, m); each row is emitted as the f64 bit pattern, the
    u64 MAX sentinel answering the empty set."""
    import xxhash

    tokens = reference_minhash_tokens(text)
    m = num_perm
    if len(tokens) < shingle_size or m == 0:
        return [_MINHASH_EMPTY] * m
    distinct = {
        xxhash.xxh64_intdigest(_minhash_frame(tokens[i : i + shingle_size]))
        for i in range(len(tokens) - shingle_size + 1)
    }
    h = [math.inf] * m
    p = [0] * m
    q = [_U64_MASK] * m
    b = [0] * m
    b[m - 1] = m
    a = m - 1
    for i, d in enumerate(sorted(distinct)):
        state = xxhash.xxh64_intdigest(_minhash_u64_frame([seed & _U64_MASK, d]))
        j = 0
        while j <= a:
            state, r = _uniform_open(state)
            state, draw = _splitmix64(state)
            k = j + draw % (m - j)
            if q[j] != i:
                q[j] = i
                p[j] = j
            if q[k] != i:
                q[k] = i
                p[k] = k
            p[j], p[k] = p[k], p[j]
            if r + j < h[p[j]]:
                # Python's floor of an infinity overflows the int
                # conversion (Rust's saturating as-cast lands at
                # usize::MAX, which the min() then caps at m - 1): the
                # oracle spells both branches.
                j_old = m - 1 if math.isinf(h[p[j]]) else min(math.floor(h[p[j]]), m - 1)
                h[p[j]] = r + j
                if j < j_old:
                    b[j_old] -= 1
                    b[j] += 1
                    while b[a] == 0:
                        a -= 1
            j += 1
    return [_MINHASH_EMPTY if math.isinf(v) else struct_bits(v) for v in h]


def struct_bits(v: float) -> int:
    """The f64 bit pattern of a finite float, as the u64 the engine emits."""
    return struct.unpack("<Q", struct.pack("<d", v))[0]


def reference_icws_signature(
    weights: dict[str, float], *, num_perm: int, seed: int = 0
) -> list[int]:
    """The ICWS oracle (Ioffe, ICDM 2010; Shrivastava's NeurIPS 2016
    Algorithm 1 restatement) over an explicit {token: weight} mapping:
    zero weights are the absent-token case, so the multiset is the
    positive entries only. Per permutation j and token (hash h, weight w):
    the stream is XXH64 over the frame ``[seed, j, h]``; five draws in
    pinned order (r's exponential pair, c's pair, then beta uniform) give
    ``r, c ~ Gamma(2, 1)`` and ``beta ~ U(0, 1)``; ``t = floor(ln(w)/r +
    beta)`` (the consistency-bearing integer active index), ``y =
    exp(r*(t - beta))``, ``z = y*exp(r)``, ``a = c/z``; the permutation's
    sample is the token minimizing ``a`` (tokens sweep in ascending
    (hash, weight) order; ties are measure-zero and break to the lower
    hash under the strict comparison). The signature rows are the winner
    pair ``(hash, t)``, t emitted as its f64 bit pattern; an empty
    multiset is the all-sentinel signature."""
    import xxhash

    items = sorted(
        (xxhash.xxh64_intdigest(_minhash_frame([token])), weight)
        for token, weight in weights.items()
        if weight > 0
    )
    m = num_perm
    if not items or m == 0:
        return [_MINHASH_EMPTY] * (2 * m)
    sig: list[int] = []
    for j in range(m):
        best: tuple[float, int, float] | None = None
        for h, w in items:
            state = xxhash.xxh64_intdigest(_minhash_u64_frame([seed & _U64_MASK, j, h]))
            state, e1 = _exponential_open(state)
            state, e2 = _exponential_open(state)
            state, e3 = _exponential_open(state)
            state, e4 = _exponential_open(state)
            state, beta = _uniform_open(state)
            r = e1 + e2
            c = e3 + e4
            t = math.floor(math.log(w) / r + beta)
            y = math.exp(r * (t - beta))
            z = y * math.exp(r)
            # IEEE float division (c/0.0 = +inf in Rust, an OverflowError
            # in Python): an underflowed z scores +inf and still wins
            # when it is the only candidate, which the None-incumbent
            # spelling below keeps.
            score = c / z if z > 0 else math.inf
            wins = best is None or score < best[0]
            if wins:
                best = (score, h, float(t))
        assert best is not None
        sig.extend([best[1], struct_bits(best[2])])
    return sig


def reference_weighted_minhash_signature(
    text_or_tokens: str | list[str] | dict[str, float], *, num_perm: int, seed: int = 0
) -> list[int]:
    """The weighted oracle over the three input spellings: a str rides
    ``reference_minhash_tokens`` (the tokenizer stream), a list is the
    literal occurrence multiset, a mapping the explicit weights; all
    reduce to the {token: weight} table ``reference_icws_signature``
    consumes. Token identity is the single-token shingle frame's XXH64,
    the same value on every spelling."""
    if isinstance(text_or_tokens, str):
        counts: dict[str, float] = {}
        for token in reference_minhash_tokens(text_or_tokens):
            counts[token] = counts.get(token, 0) + 1
    elif isinstance(text_or_tokens, dict):
        counts = dict(text_or_tokens)
    else:
        counts = {}
        for token in text_or_tokens:
            counts[token] = counts.get(token, 0) + 1
    return reference_icws_signature(counts, num_perm=num_perm, seed=seed)


def reference_minhash_weighted_jaccard(sig_a: list[int], sig_b: list[int]) -> float:
    """The generalized-Jaccard estimator: the fraction of permutations
    whose (token_hash, active-index) pairs agree."""
    assert len(sig_a) == len(sig_b) and len(sig_a) % 2 == 0 and sig_a
    num_perm = len(sig_a) // 2
    agree = sum(
        1
        for j in range(num_perm)
        if sig_a[2 * j] == sig_b[2 * j] and sig_a[2 * j + 1] == sig_b[2 * j + 1]
    )
    return agree / num_perm


def reference_minhash_jaccard(
    sig_a: list[int], sig_b: list[int], *, bits: int | None = None
) -> float:
    """The estimator oracle: the paired-row agreement fraction, masked to
    the lowest ``bits`` bits when some, with the b-bit chance correction
    ``(p_hat - 2^-b) / (1 - 2^-b)`` applied when they are."""
    assert len(sig_a) == len(sig_b) and sig_a
    if bits is None:
        agree = sum(1 for x, y in zip(sig_a, sig_b, strict=True) if x == y)
        return agree / len(sig_a)
    mask = (1 << bits) - 1
    agree = sum(1 for x, y in zip(sig_a, sig_b, strict=True) if x & mask == y & mask)
    p_hat = agree / len(sig_a)
    chance = 2.0**-bits
    return (p_hat - chance) / (1.0 - chance)


# --- the score_fusion oracle ---------------------------------------------------
#
# ``tors.score_fuse``'s three methods (the score-space sibling of the
# rank_fuse family), transcribed from the documented formulas as a naive
# pure-Python walk: dict-based dedup, list min()/max(), one accumulator
# per id. Shares no machinery with the Rust side (no dedup-index table,
# no sort-restart tie logic), so agreement is evidence about the
# contract, not a shared bug. The accumulation ORDER (lists in caller
# order, the MNZ multiplier applied once after the per-list walk) and
# every normalization convention below are the documented contract this
# oracle and the Rust core implement independently.

#: The accepted ``method=`` spellings, in the core's parse order.
SCORE_FUSION_METHODS: tuple[str, ...] = ("combmnz", "borda", "linear")


def reference_score_fuse(
    scored_lists: list[list[tuple[object, float]]],
    method: str = "combmnz",
    weights: list[float] | None = None,
    k: int | None = None,
) -> list[tuple[object, float]]:
    """The score-fusion oracle, byte-exact: one ``(id, score)`` pair per
    distinct id across all lists, fused score descending, ties broken by
    earliest first appearance across the lists in caller order, ``k``
    truncating the top N.

    The per-method formulas (docs/api.md's ``tors.score_fuse`` section
    is their normative statement):

    - ``combmnz``: ``score(d) = lists(d) x sum_i w_i x norm_i(d)`` --
      CombSUM (each list's min-max-normalized score, weighted) times
      the number of lists containing ``d``. ``norm_i`` is min-max per
      list over the list's OWN deduplicated scores; a zero-range list
      (every score equal, a single-entry list included) normalizes to
      the neutral midpoint ``0.5``; a numerator that overflows against
      an overflowed range saturates to ``1.0`` (never ``inf/inf``).
    - ``borda``: rank-based votes ``(n_i - rank_i(d)) / n_i`` weighted
      and summed -- positions vote, magnitudes never (the literature's
      Borda count, rescaled to ``[0, 1)``).
    - ``linear``: ``score(d) = sum_i w_i x norm_i(d)``, no MNZ
      multiplier (Elasticsearch's linear-retriever pattern).

    Duplicates fold to their first occurrence per list (first score
    stands, later ids advance one Borda rank); weights default to
    all-1.0; every distinct id emits (vote-existence, a fused ``0.0``
    included, ordered last)."""
    assert method in SCORE_FUSION_METHODS, method
    if weights is None:
        weights = [1.0] * len(scored_lists)
    # Fold first occurrences per list (the dedup-first contract): the
    # surviving entry's score is the FIRST occurrence's, and the later
    # ids advance one position in the (borda) ranking.
    folded: list[list[tuple[object, float]]] = []
    for lst in scored_lists:
        seen: set[object] = set()
        entries: list[tuple[object, float]] = []
        for id_, score in lst:
            if id_ in seen:
                continue
            seen.add(id_)
            entries.append((id_, float(score)))
        folded.append(entries)

    fused: dict[object, float] = {}
    counts: dict[object, int] = {}
    appearance: dict[object, int] = {}
    seen_count = 0
    for i, entries in enumerate(folded):
        if not entries:
            continue
        w = weights[i]
        if method == "borda":
            n = len(entries)
            for pos, (id_, _) in enumerate(entries):
                vote = (n - pos - 1) / n
                fused[id_] = fused.get(id_, 0.0) + w * vote
                counts[id_] = counts.get(id_, 0) + 1
                if id_ not in appearance:
                    appearance[id_] = seen_count
                    seen_count += 1
        else:
            scores = [s for _, s in entries]
            mn, mx = min(scores), max(scores)
            rng = mx - mn
            for id_, s in entries:
                if rng == 0.0:
                    norm = 0.5
                else:
                    num = s - mn
                    norm = 1.0 if math.isinf(num) else num / rng
                fused[id_] = fused.get(id_, 0.0) + w * norm
                counts[id_] = counts.get(id_, 0) + 1
                if id_ not in appearance:
                    appearance[id_] = seen_count
                    seen_count += 1
    if method == "combmnz":
        for id_ in fused:
            fused[id_] = fused[id_] * counts[id_]
    ranked = sorted(fused.items(), key=lambda t: (-t[1], appearance[t[0]]))
    if k is not None:
        ranked = ranked[:k]
    return ranked

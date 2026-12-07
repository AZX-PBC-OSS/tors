"""Contract gate for the similarity pair: ``tors.similarity_ratio`` and
``tors.get_close_matches``: difflib's shape over the same Myers engine as
``diff_opcodes``, at native speed with the GIL released.

``tors.similarity_ratio(a, b)`` is ``2.0 * M / T`` (``T = len(a) +
len(b)``) with ``M`` the matched-character total over the Myers equal-ops
(``difflib.SequenceMatcher(None, a, b).ratio()``'s formula) over a
different alignment engine, so the parity contract is validity-first, in
three parts (the ``diff_opcodes`` discipline, no false parity: the
algorithms are different and both are right):

1. **Both engines' values are valid**: every ``M`` is realizable as a
   common subsequence of the two operands (``M <= LCS(a, b)``), and
   tors's is maximal (``M == LCS(a, b)`` exactly) on the small-input
   regime the differential below covers — pinned against a pure-Python
   LCS oracle (the minimal-edit-script consequence of the Myers engine:
   minimal edits ⟺ maximal matches — WHERE THE BOUNDED SEARCH COMPLETES;
   on large hard inputs the bounded search can undercount, the bounded
   property the size-ladder test below pins).
2. **Exact agreement where the alignment is forced**: identical operands,
   empty pairs, disjoint alphabets, and the pure insert/delete classes
   with differing flanks (verified, not assumed, by gating on difflib's
   own canonical presentation (its opcode list carries exactly one
   non-equal op of the expected tag: where difflib itself is forced
   there, any two correct algorithms must agree). The
   ``tests/test_diff_opcodes.py`` assume-gating idiom, applied to the
   scalar.
3. **Pinned divergence rows, both engines' values asserted with the
   mechanism note**: difflib's longest-match recursion anchors a match
   and splits the change around it, giving a smaller ``M`` than the
   maximal one on repeated-pattern contexts: ``"ppp"`` vs ``"pwpp"``:
   difflib ``4/7`` (its anchored ``"pp"`` splits the insert, ``M = 2``)
   vs tors ``6/7`` (``M = 3 = LCS``); ``"qpqpq"`` vs ``"qpwqpq"``:
   difflib ``6/11`` (the anchored rotated equal block ``"qpq"``,
   non-minimal insert+delete split, ``M = 3``) vs tors ``10/11``
   (``M = 5 = LCS``). Both values are valid similarity ratios; tors's
   is the minimal-edit one. Difflib's ratio is direction-symmetric on
   these rows (measured), so both orders are pinned, but not in
   general: its anchored ``M`` is direction-dependent
   (``SequenceMatcher(None, "baab", "abab").ratio()`` is 0.75, the
   swapped order 0.5, measured and pinned below), and
   ``get_close_matches`` scores candidates as ``a=candidate, b=word``,
   the direction the list differential below gates on.

Degenerates are difflib's own: ``("", "")`` → ``1.0`` (``T = 0``, the
convention both engines share), ``("", "x")`` → ``0.0``, identical →
``1.0``, disjoint alphabets → ``0.0``. The scalar is bounded ``[0, 1]``,
symmetric, and ``1.0`` iff ``a == b``, all pinned over hypothesis pairs.

``tors.get_close_matches(word, possibilities, n=3, cutoff=0.6)`` is
difflib's shape over tors's own ratio: every candidate scoring ``>=
cutoff`` is kept, and the top ``n`` come back sorted by
``heapq.nlargest``'s tuple order (score descending, then candidate
string descending), the stdlib quirk that puts ``"ca"`` before ``"ac"``
for ``get_close_matches("ab", ["ac", "ca"], 2, 0.5)``. The returned
elements are the original candidate objects (references, not copies).
Because the underlying ratio diverges from difflib's on the ambiguous
classes (part 3), full-list parity with difflib is claimed only where
the two score functions agree per candidate (assumed, then asserted);
the nlargest shape is pinned structurally against ``heapq.nlargest``
over tors's own scores.

Argument-boundary pins (measured, difflib's messages in mind):

- ``n <= 0`` (zero or negative) and an out-of-range ``cutoff`` raise
  ``ValueError`` with difflib's exact message, value interpolated
  (``"n must be > 0: 0"``, ``"n must be > 0: -1"``, ``"cutoff must be
  in [0.0, 1.0]"``, measured on 3.10-3.15). ``n`` is taken signed at
  the pyo3 boundary specifically so this validation runs before any
  unsigned-extraction failure could raise ``OverflowError`` instead,
  so a caller's ``except ValueError`` guard catches every ``n <= 0`` case
  identically to difflib's own.
- ``deadline_ms`` (both functions): ``TimeoutError`` on expiry naming
  the elapsed time and the deadline; ``ValueError`` for zero, negative,
  NaN or infinity; a huge-but-finite budget is legal and saturates to
  unbounded (identical results to the default); non-numeric values
  raise ``TypeError``.
- ``possibilities`` (``get_close_matches``): accepts any ``Iterable[str]``
  (exact ``list``/``tuple``, ``set``, ``frozenset``, ``dict``/views,
  generators, custom iterables, and ``list``/``tuple`` subclasses honoring
  custom ``__iter__``); ``str``, ``bytes``, and ``bytearray`` (including
  subclasses) raise ``TypeError``; elements are validated lazily as
  pulled; non-exact-``list``/non-exact-``tuple`` iterables abort with a
  generic ``ValueError`` past the batch-size backstop, while already-
  materialized exact ``list`` and ``tuple`` inputs are exempt from that
  cap.
"""

from __future__ import annotations

import asyncio
import difflib
import heapq
import itertools
import keyword
import random
import re
import subprocess
import sys
from collections.abc import Callable, Iterable, Iterator

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

import tors.aio
from reference import diff_pair_char_shuffled
from tors import diff_opcodes, get_close_matches, similarity_ratio

# The slow pair for the deadline cells: ~120k chars of char-shuffled prose.
# 1e-9 ms rounds to Duration::ZERO in budget_from_ms so expiry fires
# deterministically on the first clock check without racing wall time.
_DEADLINE_PAIR_BYTES = 120_000
_EXPIRED_DEADLINE_MS = 1e-9
_GENEROUS_DEADLINE_MS = 1e9


def _difflib_ratio(a: str, b: str) -> float:
    """The oracle: exactly the stdlib expression ``tors.similarity_ratio``
    replaces."""
    return difflib.SequenceMatcher(None, a, b).ratio()


def _difflib_opcodes(a: str, b: str) -> list[tuple[str, int, int, int, int]]:
    return difflib.SequenceMatcher(None, a, b).get_opcodes()


def _sole_non_equal_op(
    ops: list[tuple[str, int, int, int, int]], tag: str
) -> tuple[str, int, int, int, int] | None:
    """The canonical single-op shape predicate (the diff_opcodes gate's
    idiom): ``ops`` carries exactly one non-equal op, its tag is ``tag``,
    every other op an equal, the canonical presentation of one
    contiguous change, where the minimal edit script is forced and any
    two correct algorithms must agree. ``None`` for any other shape,
    including difflib's anchored non-minimal splits."""
    non_equal = [op for op in ops if op[0] != "equal"]
    if len(non_equal) != 1 or non_equal[0][0] != tag:
        return None
    return non_equal[0]


def _lcs_length(a: str, b: str) -> int:
    """A longest-common-subsequence length by the classic DP, the
    independent oracle for the maximality claim: the matched total of a
    minimal edit script is exactly the LCS length, and no valid
    alignment's can exceed it."""
    if not a or not b:
        return 0
    previous = [0] * (len(b) + 1)
    for char_a in a:
        current = [0] * (len(b) + 1)
        for j, char_b in enumerate(b):
            if char_a == char_b:
                current[j + 1] = previous[j] + 1
            else:
                current[j + 1] = max(previous[j + 1], current[j])
        previous = current
    return previous[len(b)]


# The pinned divergence rows: where difflib's anchored alignment gives a
# smaller (valid, non-maximal) M than the Myers minimal one (the contract's
# part 3, and the diff_opcodes gate's own boundary pairs: the same
# mechanism, seen through the scalar).
_DIVERGENT_PAIRS = {("ppp", "pwpp"), ("qpqpq", "qpwqpq")}


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("", "", 1.0),
        ("", "x", 0.0),
        ("x", "", 0.0),
        ("abc", "abc", 1.0),
        ("abc", "xyz", 0.0),
        ("kitten", "sitting", 8.0 / 13.0),
        ("qabxcd", "abYcd", 0.7272727272727273),
        ("café", "cafe", 0.75),
        ("東京", "京都", 0.5),
        ("hello world", "hello there world", 0.7857142857142857),
        # The divergence rows: tors's (maximal-M) side of the pair.
        ("ppp", "pwpp", 6.0 / 7.0),
        ("qpqpq", "qpwqpq", 10.0 / 11.0),
    ],
    ids=[
        "empty-pair",
        "empty-vs-nonempty",
        "nonempty-vs-empty",
        "identical",
        "disjoint-alphabets",
        "kitten-sitting",
        "delete-replace-mix",
        "accent-delete",
        "cjk-shared-char",
        "word-insert",
        "divergent-equal-run-slide",
        "divergent-repeated-flank-rotate",
    ],
)
def test_golden_battery(a: str, b: str, expected: float) -> None:
    """The fixed anchor: every row asserts tors's exact value, and the
    unambiguous rows (everything except the pinned divergence pairs)
    must also equal the running difflib's ratio, the scalar twin of the
    diff_opcodes battery discipline."""
    assert similarity_ratio(a, b) == expected
    if (a, b) not in _DIVERGENT_PAIRS:
        assert similarity_ratio(a, b) == _difflib_ratio(a, b)


def test_the_documented_divergence_rows_both_engines_values_pinned() -> None:
    """The divergence rows, both engines' exact values asserted so the
    differences can never become silent drift; the same anchored-split
    mechanism the diff_opcodes gate pins, seen through the scalar, with
    each side's validity verified against the LCS bound (both M's are
    realizable; tors's is maximal, difflib's is not).

    ``"ppp"`` vs ``"pwpp"``: difflib's find_longest_match anchors the
    ``"pp"`` and splits the insertion around it (an insert and a delete,
    ``M = 2`` → ``4/7``); Myers slides the equal run and isolates the
    single insertion (``M = 3 = LCS`` → ``6/7``).

    ``"qpqpq"`` vs ``"qpwqpq"``: the repeated-flank rotation: the suffix
    repeats the prefix's head, difflib anchors the rotated longer equal
    block (``"qpq"``, non-minimal insert+delete split, ``M = 3`` →
    ``6/11``); tors emits the minimal contiguous insert (``M = 5 = LCS``
    → ``10/11``)."""
    for a, b in _DIVERGENT_PAIRS:
        tors_ratio = similarity_ratio(a, b)
        difflib_ratio = _difflib_ratio(a, b)
        total = len(a) + len(b)
        lcs = _lcs_length(a, b)
        assert tors_ratio == 2.0 * lcs / total
        # difflib's M: realizable (<= LCS) but strictly smaller here.
        difflib_m = difflib_ratio * total / 2.0
        assert difflib_m <= lcs
        assert difflib_m < lcs
        # Direction symmetry, measured on both engines for these rows.
        assert similarity_ratio(b, a) == tors_ratio
        assert _difflib_ratio(b, a) == difflib_ratio
    assert similarity_ratio("ppp", "pwpp") == 6.0 / 7.0
    assert _difflib_ratio("ppp", "pwpp") == 4.0 / 7.0
    assert similarity_ratio("qpqpq", "qpwqpq") == 10.0 / 11.0
    assert _difflib_ratio("qpqpq", "qpwqpq") == 6.0 / 11.0


def test_difflibs_ratio_is_direction_dependent_and_tors_is_not() -> None:
    """The measured stdlib fact the get_close_matches differential below
    had to respect: difflib's anchored ``M`` is not symmetric in its
    operands: ``SequenceMatcher(None, "baab", "abab").ratio()`` is 0.75
    while the swapped order gives 0.5 (the anchored recursion finds a
    different, equally valid, smaller-``M`` alignment from the other
    direction), and ``difflib.get_close_matches`` scores its candidates
    with ``a=candidate, b=word`` (``set_seq2(word)`` once, ``set_seq1(x)``
    per candidate), the direction a naive ``SequenceMatcher(None, word,
    x)`` oracle gets wrong. tors's LCS-based scalar is symmetric by
    construction (pinned over hypothesis pairs below), which is also why
    full-list parity with difflib can only be claimed where the two
    engines' per-candidate scores agree in the direction
    ``get_close_matches`` actually uses."""
    assert _difflib_ratio("baab", "abab") == 0.75
    assert _difflib_ratio("abab", "baab") == 0.5
    assert similarity_ratio("baab", "abab") == similarity_ratio("abab", "baab") == 0.75


# --- The forced-class parity properties (the assume-gating idiom) ----------------------
#
# Generator alphabets are disjoint by class (context over one alphabet,
# the changed content over another), so the changed block's content is
# forced into the non-equal ops, but difflib's presentation is not
# (repeated flanks let it anchor a rotated block and split the change,
# the divergence rows' mechanism). The unambiguous class is
# difflib's own answer, so exact parity is asserted only where difflib
# emits the canonical single-op shape.
_CONTEXT_ALPHABET = "pqrs"
_CHANGED_ALPHABET = "xyzw"


@st.composite
def _pure_insert_pair(draw: st.DrawFn) -> tuple[str, str]:
    prefix = draw(st.text(alphabet=_CONTEXT_ALPHABET, max_size=8))
    suffix = draw(st.text(alphabet=_CONTEXT_ALPHABET, max_size=8))
    inserted = draw(st.text(alphabet=_CHANGED_ALPHABET, min_size=1, max_size=8))
    # The one-character flank guard excludes the adjacent-slide shape.
    assume(not prefix or not suffix or prefix[-1] != suffix[0])
    return prefix + suffix, prefix + inserted + suffix


@st.composite
def _pure_delete_pair(draw: st.DrawFn) -> tuple[str, str]:
    prefix = draw(st.text(alphabet=_CONTEXT_ALPHABET, max_size=8))
    suffix = draw(st.text(alphabet=_CONTEXT_ALPHABET, max_size=8))
    deleted = draw(st.text(alphabet=_CHANGED_ALPHABET, min_size=1, max_size=8))
    assume(not prefix or not suffix or prefix[-1] != suffix[0])
    return prefix + deleted + suffix, prefix + suffix


@given(_pure_insert_pair())
@settings(max_examples=400)
def test_pure_inserts_match_difflib_where_the_alignment_is_forced(pair: tuple[str, str]) -> None:
    """Generated pure-insert pairs, gated to the unambiguous
    subset: exact agreement is asserted only where difflib's own answer
    carries the canonical single-insert shape: there ``M`` is forced
    (the whole inserted block is unmatched, everything else matches) and
    any two correct algorithms must produce the same ratio. The gate
    excludes the repeated-flank class where difflib's anchored split
    drops its ``M`` below the LCS (the pinned rows); tors's answer there
    is carried by the LCS-maximality property below, not by this
    claim."""
    a, b = pair
    assume(_sole_non_equal_op(_difflib_opcodes(a, b), "insert") is not None)
    assert similarity_ratio(a, b) == _difflib_ratio(a, b)


@given(_pure_delete_pair())
@settings(max_examples=400)
def test_pure_deletes_match_difflib_where_the_alignment_is_forced(pair: tuple[str, str]) -> None:
    """The mirror of the insert class, same gating: exact agreement only
    where difflib itself presents the canonical single-delete shape."""
    a, b = pair
    assume(_sole_non_equal_op(_difflib_opcodes(a, b), "delete") is not None)
    assert similarity_ratio(a, b) == _difflib_ratio(a, b)


@given(st.text(max_size=24))
@settings(max_examples=300)
def test_identical_pairs_agree_with_difflib(text: str) -> None:
    """Identical operands (arbitrary small text, non-ASCII and the empty
    string included): both engines give ``1.0`` (or the empty pair's
    ``1.0`` convention, the one degenerate where ``T = 0``)."""
    assert similarity_ratio(text, text) == _difflib_ratio(text, text) == 1.0


# --- The validity-first oracle and structural properties -------------------------------


@given(st.text(max_size=24), st.text(max_size=24))
@settings(max_examples=300)
def test_ratio_is_two_lcs_over_total_over_arbitrary_pairs(a: str, b: str) -> None:
    """The maximality differential on the small-input regime, the strongest
    form of validity-first: over arbitrary pairs (any alphabets, shared or
    disjoint), tors's matched total is exactly the LCS length (the
    minimal-edit-script consequence: minimal edits ⟺ maximal matches), so
    the scalar is ``2.0 * LCS(a, b) / (len(a) + len(b))`` with the empty
    pair's ``1.0`` convention. An anchoring-dependent ``M`` (difflib's)
    breaks this on the first repeated-flank pair it draws; a validity bug
    of any kind breaks it on the first draw at all.

    The regime boundary is real and documented: past the
    bounded search's limits the engine can undercount — the size ladder
    below pins what IS guaranteed there."""
    if not a and not b:
        assert similarity_ratio(a, b) == 1.0
        return
    expected = 2.0 * _lcs_length(a, b) / (len(a) + len(b))
    assert similarity_ratio(a, b) == expected


# --- The size ladder: the documented BOUNDED property past the small-input regime ----
#
# The M == LCS differential above is pinned at <= 24 chars, below where the
# bounded Myers search starts trimming (at 8000 chars over a
# 3-char alphabet tors scores 0.7120 where the true LCS ratio is 0.7151 —
# a ~1% undercount, the engine accepting a good non-minimal split).
# diff_impl.rs's module docs pin the bounded property (M <= LCS valid, no
# lower bound past the search's limits); the ladder below is that pin's
# teeth. The ladder pins validity (M <= LCS) plus a DRIFT GUARD on the
# undercount:
# a round floor (90% of the true LCS) sitting well below every ratio the
# fixed-seed ladder measures (maximality holds outright through 512; the
# undercounts start at 1024, min observed ratio 0.972 at n=1024/alpha=26,
# seed 42) so a gross regression — an engine swap, a heuristic change —
# fails loudly, while honest bounded-search wobble passes. THE FLOOR IS
# NOT A CONTRACT: it is an empirical drift guard over one deterministic
# ladder, and the doc gap it works around (no documented lower bound) is
# tracked in the docs' bounded-property wording.
_LADDER_SIZES = (32, 64, 128, 256, 512, 1024)
_LADDER_ALPHABETS = (2, 3, 5, 26)
_LADDER_SEED = 42
_LCS_DRIFT_GUARD_FLOOR = 0.9


@pytest.mark.parametrize("n", _LADDER_SIZES)
@pytest.mark.parametrize("alpha", _LADDER_ALPHABETS)
def test_size_ladder_m_stays_valid_and_near_maximal(n: int, alpha: int) -> None:
    """The bounded-search size ladder: over seeded random pairs at sizes
    32..1024 and alphabet sizes 2/3/5/26, M is VALID (<= the true LCS,
    diff_impl.rs's documented guarantee) and — the drift guard, not a
    contract — at least 90% of the true LCS. The measured ladder sits far
    above the floor (maximality holds outright through 512; the observed
    undercounts start at 1024, worst ratio 0.972), so only a gross
    regression can trip it; the small-input regime above keeps the exact
    M == LCS differential."""
    alphabet = "abcdefghijklmnopqrstuvwxyz"[:alpha]
    rng = random.Random(_LADDER_SEED * 1_000_003 + n * 97 + alpha)
    a = "".join(rng.choice(alphabet) for _ in range(n))
    b = "".join(rng.choice(alphabet) for _ in range(n))
    ratio = similarity_ratio(a, b)
    m = round(ratio * (len(a) + len(b)) / 2)
    lcs = _lcs_length(a, b)
    assert m <= lcs, f"M {m} exceeds the true LCS {lcs} (validity broken)"
    assert m >= _LCS_DRIFT_GUARD_FLOOR * lcs, (
        f"M {m} fell below {_LCS_DRIFT_GUARD_FLOOR:.0%} of the true LCS {lcs} "
        f"at n={n}/alpha={alpha} (ratio {m / lcs:.4f}): the "
        "bounded search's undercount moved past the drift guard — re-measure "
        "the ladder and re-pin the floor deliberately if this is an intended "
        "engine change (the floor is a drift guard, not a contract)"
    )


def test_past_difflibs_autojunk_threshold_the_oracle_is_autojunk_false() -> None:
    """The autojunk differential (the parity contract's third divergence
    class, next to the repeated-flank rows above): difflib's
    ``SequenceMatcher`` defaults to ``autojunk=True``, which junk-handles
    every element appearing more than ``len(b)//100 + 1`` times once
    ``len(b) >= 200`` — dropping it from matching — and
    ``difflib.get_close_matches`` uses that default and cannot turn it
    off. tors deliberately keeps the un-heuristic'd answer, so past the
    threshold plain difflib diverges (here ``0.0`` vs ``0.9983…``, a
    single ``replace`` op vs ``delete``+``equal``) while exact agreement
    holds with ``SequenceMatcher(None, a, b, autojunk=False)`` — the
    oracle spelling the docs name. Pinned across all three surfaces:
    the scalar, the opcode list, and the close-match list (scored as
    ``a=candidate, b=word``, the direction the list differential gates
    on)."""
    a, b = "y" + "x" * 300, "x" * 300
    assert len(b) >= 200
    oracle = difflib.SequenceMatcher(None, a, b, autojunk=False)
    # Plain difflib's default answer, both values pinned so the divergence
    # can never become silent drift (the test_the_documented_divergence_rows
    # discipline).
    assert difflib.SequenceMatcher(None, a, b).ratio() == 0.0
    assert difflib.SequenceMatcher(None, a, b).get_opcodes() == [("replace", 0, 301, 0, 300)]
    assert similarity_ratio(a, b) == oracle.ratio()
    assert diff_opcodes(a, b) == oracle.get_opcodes()
    # get_close_matches: the candidate difflib's autojunk drops (ratio
    # 0.0 there) is kept by tors, exactly as the autojunk=False score says.
    assert difflib.get_close_matches(b, [a], 1, 0.6) == []
    assert get_close_matches(b, [a], 1, 0.6) == [a]


@given(st.text(max_size=24), st.text(max_size=24))
@settings(max_examples=300)
def test_bounds_symmetry_and_identity_over_arbitrary_pairs(a: str, b: str) -> None:
    """The structural properties: bounded in ``[0.0, 1.0]``,
    direction-symmetric, ``1.0`` exactly when the operands are equal
    (and the empty pair), never above ``1.0`` even for pathological
    repeated content."""
    ratio = similarity_ratio(a, b)
    assert 0.0 <= ratio <= 1.0
    assert similarity_ratio(b, a) == ratio
    assert (ratio == 1.0) == (a == b)


# --- The deadline contract ------------------------------------------------------------


class TestSimilarityRatioDeadline:
    def test_a_slow_pair_exceeding_the_deadline_raises_timeout_error(self) -> None:
        """``deadline_ms`` bounds the whole call: an expired budget fires
        ``TimeoutError`` naming the elapsed cost and the deadline, with the
        incomplete result discarded."""
        a, b = diff_pair_char_shuffled(_DEADLINE_PAIR_BYTES)
        with pytest.raises(TimeoutError, match="deadline") as excinfo:
            similarity_ratio(a, b, deadline_ms=_EXPIRED_DEADLINE_MS)
        assert type(excinfo.value) is TimeoutError
        message = str(excinfo.value)
        assert re.search(r"deadline_ms 0\.000ms\b", message), message
        assert re.search(r"elapsed \d+(\.\d+)?\s*ms", message), message

    def test_deadline_none_is_the_default_and_unchanged(self) -> None:
        """``deadline_ms=None`` is exactly the unbounded behavior; the
        parameter is purely additive."""
        assert similarity_ratio("kitten", "sitting") == similarity_ratio(
            "kitten", "sitting", deadline_ms=None
        )

    def test_a_generous_deadline_yields_the_identical_ratio(self) -> None:
        """A deadline the search never reaches changes nothing: a
        far-future budget saturates to unbounded and the scalar is
        byte-identical to the default call."""
        assert similarity_ratio(
            "qpqpq", "qpwqpq", deadline_ms=_GENEROUS_DEADLINE_MS
        ) == similarity_ratio("qpqpq", "qpwqpq")

    @pytest.mark.parametrize("bad", [0.0, -50.0, float("nan"), float("inf")])
    def test_nonpositive_or_nonfinite_deadlines_raise_value_error(self, bad: float) -> None:
        """A budget must be positive and finite: zero, negative, NaN and
        infinity are caller bugs, not instant timeouts or an unbounded
        alias; refused with the exact message before any work runs."""
        with pytest.raises(
            ValueError, match="^deadline_ms must be a positive finite number of milliseconds$"
        ):
            similarity_ratio("abc", "abd", deadline_ms=bad)

    def test_a_non_numeric_deadline_raises_type_error(self) -> None:
        with pytest.raises(TypeError):
            similarity_ratio("abc", "abd", deadline_ms="50")  # type: ignore[arg-type]


# --- get_close_matches ----------------------------------------------------------------


class TestGetCloseMatches:
    @pytest.mark.parametrize(
        ("word", "possibilities", "kwargs", "expected"),
        [
            # difflib's own docstring battery, verbatim (the keyword list
            # is the stdlib docstring's own corpus).
            ("appel", ["ape", "apple", "peach", "puppy"], {}, ["apple", "ape"]),
            ("wheel", keyword.kwlist, {}, ["while"]),
            ("Apple", keyword.kwlist, {}, []),
            ("accept", keyword.kwlist, {}, ["except"]),
            # The tie-order quirk: equal scores come back candidate-string
            # descending (heapq.nlargest's tuple order): "ca" before "ac".
            ("ab", ["ac", "ca"], {"n": 2, "cutoff": 0.5}, ["ca", "ac"]),
            # n larger than the matching set returns every match.
            ("ab", ["ac", "ca"], {"n": 10, "cutoff": 0.5}, ["ca", "ac"]),
            # The cutoff boundary: 0.0 keeps everything, 1.0 keeps only
            # exact matches.
            ("ab", ["ab", "ac"], {"cutoff": 0.0}, ["ab", "ac"]),
            ("ab", ["ab", "ac"], {"cutoff": 1.0}, ["ab"]),
            # Empty possibilities: empty answer, no error.
            ("ab", [], {}, []),
        ],
        ids=[
            "difflib-docstring-appel",
            "difflib-docstring-wheel-kwlist",
            "difflib-docstring-apple-case-sensitive-kwlist",
            "difflib-docstring-accept-kwlist",
            "tie-order-nlargest-quirk",
            "n-exceeds-matches",
            "cutoff-zero-keeps-all",
            "cutoff-one-exact-only",
            "empty-possibilities",
        ],
    )
    def test_docstring_battery(
        self,
        word: str,
        possibilities: list[str],
        kwargs: dict[str, int | float],
        expected: list[str],
    ) -> None:
        """The difflib docstring battery (its own kwlist corpus) plus the
        shape edges (tie order, ``n`` over the match count, the cutoff
        boundary, empty input): every row equals difflib's own answer;
        these pools sit in the forced-alignment classes, so the two
        engines' per-candidate scores agree where it counts (at or above
        the cutoff) and the selection, order, and length must agree with
        them."""
        tors_result = get_close_matches(word, possibilities, **kwargs)
        stdlib_result = difflib.get_close_matches(word, possibilities, **kwargs)
        assert tors_result == expected
        assert tors_result == stdlib_result

    def test_returns_the_original_candidate_objects(self) -> None:
        """The zero-marshalling claim as an object-level fact: the
        returned elements are the caller's candidate objects
        (references, not copies or fresh equals), so identity-sensitive
        callers (interning assumptions, ``id`` keys) see their own
        objects come back."""
        possibilities = ["ape", "apple", "peach", "puppy"]
        result = get_close_matches("appel", possibilities, 3, 0.4)
        assert result[0] == "apple"
        assert result[0] is possibilities[1]
        assert all(any(candidate is original for original in possibilities) for candidate in result)

    @given(
        st.text(alphabet="ab", min_size=0, max_size=6),
        st.lists(
            st.text(alphabet="ab", min_size=0, max_size=6),
            min_size=0,
            max_size=8,
            unique=True,
        ),
        st.integers(min_value=1, max_value=5),
        st.floats(min_value=0.0, max_value=1.0, allow_nan=False),
    )
    @settings(max_examples=300)
    def test_matches_difflib_wherever_the_two_score_functions_agree(
        self, word: str, possibilities: list[str], n: int, cutoff: float
    ) -> None:
        """The parity differential for the list, gated in the
        direction that matters: difflib's ``get_close_matches`` scores
        each candidate as ``SequenceMatcher(None, candidate, word)``
        (``set_seq2(word)`` once, ``set_seq1(x)`` per candidate), and its
        anchored ratio is direction-dependent (pinned above), so the gate
        compares against that exact spelling. Where the two score
        functions agree on every candidate (the forced-alignment
        classes), the selection, the order (ties included), and the
        length must all equal difflib's; where they do not (the
        anchored-split classes, the pinned divergence mechanism), the
        lists legitimately differ; that divergence is recorded, not
        asserted away."""
        assume(
            all(
                similarity_ratio(word, candidate) == _difflib_ratio(candidate, word)
                for candidate in possibilities
            )
        )
        assert get_close_matches(word, possibilities, n, cutoff) == difflib.get_close_matches(
            word, possibilities, n, cutoff
        )

    @given(
        st.text(alphabet="abc", min_size=0, max_size=6),
        st.lists(
            st.text(alphabet="abc", min_size=0, max_size=6),
            min_size=0,
            max_size=8,
            unique=True,
        ),
        st.integers(min_value=1, max_value=5),
        st.floats(min_value=0.0, max_value=1.0, allow_nan=False),
    )
    @settings(max_examples=300)
    def test_is_nlargest_over_its_own_scores_with_the_difflib_filter(
        self, word: str, possibilities: list[str], n: int, cutoff: float
    ) -> None:
        """The structural pin of the selection shape (no difflib needed):
        the answer is exactly ``heapq.nlargest(n, [(score, candidate) for
        candidate in possibilities if score >= cutoff])`` over tors's own
        similarity_ratio, which is difflib's own construction
        (``result.append((s.ratio(), x))`` then ``_nlargest``), tie order
        and all: nlargest compares the tuples, so equal scores order by
        candidate string descending. Where the score functions diverge
        the two engines' lists diverge with them; the shape never
        does."""
        scored = [
            (similarity_ratio(word, candidate), candidate)
            for candidate in possibilities
            if similarity_ratio(word, candidate) >= cutoff
        ]
        expected = [candidate for _, candidate in heapq.nlargest(n, scored)]
        assert get_close_matches(word, possibilities, n, cutoff) == expected

    def test_n_zero_matches_difflibs_value_error_exactly(self) -> None:
        """``n = 0`` is refused with difflib's exact message, value
        interpolated: ``"n must be > 0: 0"`` (measured on 3.10-3.15
        here). ``n`` is taken signed specifically so this validation runs
        before any unsigned-extraction failure could pre-empt it (see the
        negative-``n`` test below)."""
        with pytest.raises(ValueError, match=r"^n must be > 0: 0$"):
            get_close_matches("ab", ["abc"], n=0)

    def test_negative_n_matches_difflib_exactly(self) -> None:
        """The negative-``n`` boundary now matches difflib exactly:
        both raise ``ValueError("n must be > 0: -1")``, so a caller's
        ``except ValueError`` guard catches it identically. Previously
        tors's unsigned argument extraction refused the negative int
        before the ``n > 0`` check ran, surfacing ``OverflowError``
        instead; ``n`` is now taken signed at the pyo3 boundary so the
        stdlib-shaped validation runs first."""
        with pytest.raises(ValueError, match=r"^n must be > 0: -1$"):
            difflib.get_close_matches("ab", ["ac"], n=-1)
        with pytest.raises(ValueError, match=r"^n must be > 0: -1$"):
            get_close_matches("ab", ["ac"], n=-1)

    @pytest.mark.parametrize("cutoff", [-0.1, 1.1, -1.0, 2.0])
    def test_out_of_range_cutoffs_raise_value_error(self, cutoff: float) -> None:
        """``cutoff`` outside ``[0.0, 1.0]`` is refused with difflib's own
        message including the interpolated value (verified against the
        running stdlib; the interpolation was added with the ``n``-validation
        fix, and both messages are now difflib-exact). The boundary values
        0.0 and 1.0 are legal, pinned by the battery's cutoff rows
        above."""
        with pytest.raises(ValueError, match="^cutoff must be in \\[0.0, 1.0\\]: -?\\d"):
            get_close_matches("ab", ["abc"], cutoff=cutoff)

    def test_a_slow_pair_exceeding_the_deadline_raises_timeout_error(self) -> None:
        """The deadline bounds the whole call: the first candidate whose
        ratio search cannot finish inside the budget aborts the sweep
        with ``TimeoutError`` (the word here is the char-shuffled hard
        pair's a-side, its partner the first candidate)."""
        a, b = diff_pair_char_shuffled(_DEADLINE_PAIR_BYTES)
        with pytest.raises(TimeoutError, match="deadline") as excinfo:
            get_close_matches(a, [b, "zzz"], deadline_ms=_EXPIRED_DEADLINE_MS)
        assert type(excinfo.value) is TimeoutError
        message = str(excinfo.value)
        assert re.search(r"deadline_ms 0\.000ms\b", message), message
        assert re.search(r"elapsed \d+(\.\d+)?\s*ms", message), message

    def test_a_generous_deadline_yields_the_identical_list(self) -> None:
        """A far-future budget saturates to unbounded: the answer is
        byte-identical to the default call, and ``None`` is the default
        (purely additive parameter)."""
        possibilities = ["ape", "apple", "peach", "puppy"]
        assert get_close_matches(
            "appel", possibilities, deadline_ms=_GENEROUS_DEADLINE_MS
        ) == get_close_matches("appel", possibilities)
        assert get_close_matches("appel", possibilities, deadline_ms=None) == get_close_matches(
            "appel", possibilities
        )

    @pytest.mark.parametrize("bad", [0.0, -50.0, float("nan"), float("inf")])
    def test_nonpositive_or_nonfinite_deadlines_raise_value_error(self, bad: float) -> None:
        with pytest.raises(
            ValueError, match="^deadline_ms must be a positive finite number of milliseconds$"
        ):
            get_close_matches("ab", ["abc"], deadline_ms=bad)

    @pytest.mark.parametrize(
        "bad_call",
        [
            lambda: get_close_matches(123, ["abc"]),  # type: ignore[arg-type]
            lambda: get_close_matches(None, ["abc"]),  # type: ignore[arg-type]
            lambda: get_close_matches("ab", "abc"),
            lambda: get_close_matches("ab", ""),
            lambda: get_close_matches("ab", b"abc"),  # type: ignore[arg-type]
            lambda: get_close_matches("ab", b""),  # type: ignore[arg-type]
            lambda: get_close_matches("ab", bytearray(b"abc")),  # type: ignore[arg-type]
            lambda: get_close_matches("ab", bytearray()),  # type: ignore[arg-type]
            lambda: get_close_matches("ab", None),  # type: ignore[arg-type]
            lambda: get_close_matches("ab", 123),  # type: ignore[arg-type]
            lambda: get_close_matches("ab", [1, 2]),  # type: ignore[list-item]
            lambda: get_close_matches("ab", ("a", 1)),  # type: ignore[arg-type]
            lambda: get_close_matches("ab", {"a", 1}),  # type: ignore[arg-type]
            lambda: get_close_matches("ab", (x for x in ["a", 1])),  # type: ignore[arg-type]
        ],
        ids=[
            "int-word",
            "none-word",
            "bare-str",
            "empty-str",
            "bare-bytes",
            "empty-bytes",
            "bare-bytearray",
            "empty-bytearray",
            "none-possibilities",
            "int-possibilities",
            "non-str-in-list",
            "non-str-in-tuple",
            "non-str-in-set",
            "non-str-in-generator",
        ],
    )
    def test_non_str_word_or_possibilities_raise_type_error(
        self, bad_call: Callable[[], object]
    ) -> None:
        """``word`` must be ``str`` and ``possibilities`` an iterable of ``str``
        (``str`` / ``bytes`` / ``bytearray`` are rejected up front to prevent
        silent character splitting or empty-bytes no-ops)."""
        with pytest.raises(TypeError):
            bad_call()

    def test_str_bytes_bytearray_subclasses_raise_type_error(self) -> None:
        """Subclasses of ``str``, ``bytes``, and ``bytearray`` (even a ``str``
        subclass overriding ``__iter__``) are rejected up front via instance
        checks rather than exact-type checks."""

        class StrSub(str):
            pass

        class IterStrSub(str):
            def __iter__(self) -> Iterator[str]:
                yield "apple"

        class BytesSub(bytes):
            pass

        class ByteArraySub(bytearray):
            pass

        for bad in (
            StrSub("apple"),
            IterStrSub("apple"),
            BytesSub(b"apple"),
            ByteArraySub(b"apple"),
        ):
            with pytest.raises(TypeError):
                get_close_matches("appel", bad)  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "make_possibilities",
        [
            lambda items: tuple(items),
            lambda items: set(items),
            lambda items: frozenset(items),
            lambda items: {item: idx for idx, item in enumerate(items)},
            lambda items: {item: idx for idx, item in enumerate(items)}.keys(),
            lambda items: (item for item in items),
        ],
        ids=["tuple", "set", "frozenset", "dict", "dict-keys", "generator"],
    )
    def test_accepts_any_str_iterable(
        self, make_possibilities: Callable[[list[str]], Iterable[str]]
    ) -> None:
        base = ["ape", "apple", "peach", "puppy"]
        expected = difflib.get_close_matches("appel", base)
        assert get_close_matches("appel", make_possibilities(base)) == expected == ["apple", "ape"]

    def test_accepts_custom_iterable_and_honors_subclass_iter_overrides(self) -> None:
        class CustomIterable:
            def __iter__(self) -> Iterator[str]:
                yield from ("ape", "apple", "peach")

        class OverrideList(list[str]):
            def __iter__(self) -> Iterator[str]:
                yield "apple"

        class OverrideTuple(tuple[str, ...]):
            def __iter__(self) -> Iterator[str]:
                yield "apple"

        assert get_close_matches("appel", CustomIterable()) == ["apple", "ape"]
        assert get_close_matches("appel", OverrideList(["ape", "peach"])) == ["apple"]
        assert get_close_matches("appel", OverrideTuple(("ape", "peach"))) == ["apple"]

    @pytest.mark.parametrize(
        "possibilities",
        [(), set(), frozenset(), {}, {}.keys(), (x for x in ())],
        ids=["tuple", "set", "frozenset", "dict", "dict-keys", "generator"],
    )
    def test_empty_iterables_return_empty_list(self, possibilities: Iterable[str]) -> None:
        assert get_close_matches("appel", possibilities) == []

    def test_non_list_iterables_preserve_candidate_object_identity(self) -> None:
        apple = "".join(["app", "le"])
        ape = "".join(["a", "pe"])
        for possibilities in (
            (ape, apple, "peach"),
            frozenset({ape, apple, "peach"}),
            (item for item in (ape, apple, "peach")),
        ):
            result = get_close_matches("appel", possibilities)
            assert result == ["apple", "ape"]
            assert result[0] is apple
            assert result[1] is ape

    @pytest.mark.parametrize(
        "kwargs",
        [{"n": 0}, {"n": -1}, {"cutoff": 1.5}, {"deadline_ms": 0.0}],
        ids=["n-zero", "n-negative", "cutoff-out-of-range", "deadline-zero"],
    )
    def test_validation_errors_do_not_consume_generator(
        self, kwargs: dict[str, int | float]
    ) -> None:
        pulled = 0

        def tracked() -> Iterator[str]:
            nonlocal pulled
            pulled += 1
            yield "apple"

        with pytest.raises(ValueError):
            get_close_matches("appel", tracked(), **kwargs)  # type: ignore[arg-type]
        assert pulled == 0

    def test_generator_error_and_bad_element_fail_immediately(self) -> None:
        steps = 0

        def bad_then_boom() -> Iterator[object]:
            nonlocal steps
            steps += 1
            yield 123
            steps += 1
            raise RuntimeError("must not reach past first invalid item")

        with pytest.raises(TypeError):
            get_close_matches("ab", bad_then_boom())  # type: ignore[arg-type]
        assert steps == 1

        with pytest.raises(TypeError):
            get_close_matches("ab", itertools.repeat(123))  # type: ignore[arg-type]

        def failing_gen() -> Iterator[str]:
            yield "apple"
            raise RuntimeError("iterator failed")

        with pytest.raises(RuntimeError, match="^iterator failed$"):
            get_close_matches("appel", failing_gen())

    def test_lone_surrogate_inside_non_list_iterable_raises_unicode_encode_error(self) -> None:
        with pytest.raises(UnicodeEncodeError):
            get_close_matches("ab", ("ac", "\ud800"))
        with pytest.raises(UnicodeEncodeError):
            get_close_matches("ab", (s for s in ("ac", "\ud800")))

    def test_generic_iterable_cap_boundary_and_exact_list_tuple_exemption(self) -> None:
        """Pin both sides of the generic-iterable batch cap and the exact
        ``list``/``tuple`` exemption: a finite generic iterable at the cap
        succeeds, cap + 1 aborts with a generic ``ValueError`` (no numeric cap
        value leaked, and no false "unbounded" claim), while already-
        materialized exact ``list`` and ``tuple`` inputs of the same size are
        accepted."""
        cap = 1_000_000
        assert get_close_matches("ab", itertools.repeat("z", cap), cutoff=1.0) == []

        with pytest.raises(ValueError, match="too many items") as excinfo:
            get_close_matches("ab", itertools.repeat("z", cap + 1), cutoff=1.0)
        message = str(excinfo.value)
        assert "1000000" not in message
        assert "1_000_000" not in message
        assert "unbounded" not in message.lower()

        assert get_close_matches("ab", ["z"] * (cap + 1), cutoff=1.0) == []
        assert get_close_matches("ab", ("z",) * (cap + 1), cutoff=1.0) == []

    def test_endless_string_iterator_aborts_with_value_error_in_subprocess(self) -> None:
        """An endless iterator aborts cleanly with ``ValueError``; run in a
        disposable subprocess so a cap regression fails on timeout instead of
        hanging or OOMing the pytest worker."""
        probe = (
            "import itertools, tors\n"
            "try:\n"
            "    tors.get_close_matches('ab', itertools.repeat('abc'))\n"
            "except ValueError as exc:\n"
            "    print('REFUSED ' + str(exc))\n"
            "else:\n"
            "    print('RETURNED')\n"
            "    raise SystemExit(3)\n"
        )
        try:
            proc = subprocess.run(
                [sys.executable, "-c", probe],
                capture_output=True,
                text=True,
                timeout=60,
            )
        except subprocess.TimeoutExpired:
            pytest.fail(
                "get_close_matches consumed an endless iterator until the 60s "
                "timeout: the generic-iterable walk is unbounded"
            )
        assert proc.returncode == 0, f"the probe child failed: {proc.stderr[-800:]}"
        head, _, message = proc.stdout.strip().partition(" ")
        assert head == "REFUSED", proc.stdout
        assert "too many items" in message
        assert "1000000" not in message
        assert "1_000_000" not in message

    def test_aio_accepts_non_list_iterables(self) -> None:
        result = asyncio.run(
            tors.aio.get_close_matches("appel", frozenset({"ape", "apple", "peach"}))
        )
        assert result == ["apple", "ape"]

    def test_non_numeric_deadline_raises_type_error(self) -> None:
        with pytest.raises(TypeError):
            get_close_matches("ab", ["abc"], deadline_ms="50")  # type: ignore[arg-type]

    @pytest.mark.parametrize("bad_n", ["3", 3.0, None])
    def test_non_int_n_raises_type_error(self, bad_n: object) -> None:
        """``n`` and ``cutoff`` are the only two parameters of this function
                without a type-boundary test (word, possibilities, and deadline_ms
        each have one above); ``n: isize`` is
                extracted the same pyo3 way as everything else that is tested."""
        with pytest.raises(TypeError):
            get_close_matches("ab", ["abc"], n=bad_n)  # type: ignore[arg-type]

    @pytest.mark.parametrize("bad_cutoff", ["0.6", None])
    def test_non_float_cutoff_raises_type_error(self, bad_cutoff: object) -> None:
        with pytest.raises(TypeError):
            get_close_matches("ab", ["abc"], cutoff=bad_cutoff)  # type: ignore[arg-type]

    def test_duplicate_candidates_keep_input_order_on_ties(self) -> None:
        """Documented tie-breaking (src/py/fuzzy.rs, src/diff_impl.rs): equal
        ``(score, string)`` pairs keep input order, pinned by a Rust unit
        test but never exercised at the Python boundary, since every
        hypothesis strategy below uses ``unique=True`` candidates and no
        hand-written row repeats a candidate."""
        assert get_close_matches("ab", ["ac", "ac"], n=2, cutoff=0.5) == ["ac", "ac"]

    def test_duplicate_candidates_are_distinct_returned_objects(self) -> None:
        """The zero-marshalling identity claim holds per-occurrence too:
        two equal-valued but distinct candidate objects both come back as
        themselves, not collapsed to one."""
        a, b = "ac", "ac"[:]  # distinct str objects with equal value
        possibilities = [a, b]
        result = get_close_matches("ab", possibilities, n=2, cutoff=0.5)
        assert result == ["ac", "ac"]

    def test_unicode_candidates_are_scored_by_codepoint_not_byte(self) -> None:
        """Every sibling fuzzy function (jaro/jaro_winkler/levenshtein/
        similarity_ratio) carries an explicit multi-byte case (café, 東京,
        emoji); this function scores candidates through the exact same
        char-level matched_chars engine (src/diff_impl.rs) but had zero
        Unicode coverage, so a char-vs-byte boundary regression reachable
        only through the candidate-list path would go undetected."""
        possibilities = ["café", "cafe", "东京", "🦀crab", "unrelated"]
        result = get_close_matches("café", possibilities, n=5, cutoff=0.0)
        assert result[0] == "café"
        stdlib_result = difflib.get_close_matches("café", possibilities, n=5, cutoff=0.0)
        assert result == stdlib_result

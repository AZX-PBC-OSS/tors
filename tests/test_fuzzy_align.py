"""Contract gate for ``tors.fuzzy_align_tokens``: semi-global fuzzy token
alignment, the Python face of ``tors::fuzzy_align_impl``.

The surface locates the haystack token span that best matches a whole query
token sequence, allowing character-level typos inside a token, and returns
``{"start", "end", "score", "cost", "operations"}`` or ``None`` when the
haystack carries no positive evidence for the query. This module pins the
observable contract end to end through the rebuilt extension:

1. **Known rows**: boundary-token swallowing, four-digit year separation at
   the default threshold and at ``0.75``, an OCR typo, a missing query token,
   an interior haystack token, and the exact-match fast path, each with its
   literal span, cost, and score.
2. **A brute-force reference oracle** (a plain Python span enumeration with
   its own Wagner-Fischer character DP, spelled out rather than called from
   production) differentially pins ``(start, end, cost, score)`` and the
   ``operations`` list (cost sum, index reconstruction, kind/token
   agreement) over random and edge token sequences.
3. **Determinism and gates**: the ``(cost, span length, start)`` tie-break,
   ``token_threshold`` in ``{0.0, 0.75, 0.8, 1.0}``, ``min_score`` inclusive
   at an exactly representable boundary, empty input returning ``None`` only
   after scalar validation, the bounded-traceback refusal's ``.kind``, and a
   deterministic ``deadline_ms`` timeout.
4. **The trust boundary**: the full validation matrix for the scalar options
   and for both token sequences (bare ``str``, non-sequences, non-``str``
   items, lone surrogates).

The GIL-release and scaling claims are measured in the timing lane that owns
them; this module is deterministic and runs under
``pytest -m "not timing and not sweep"``.
"""

from __future__ import annotations

from collections.abc import Sequence

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import tors

# The core's fixed-point scale: one unit gap, and one operation's normalized
# character distance, are carried in parts per million of this.
_COST_SCALE = 1_000_000

# A tiny positive deadline expires on the first cooperative check, so the
# timeout row needs no wall-clock wait and no large input.
_EXPIRED_DEADLINE_MS = 1e-9


# --- the brute-force reference oracle -------------------------------------


def _to_ppm(value: float) -> int:
    """Half-up rounding onto the fixed-point scale, the core's rule (the
    accepted values are non-negative, where ``floor(x + 0.5)`` is half-up)."""
    return int(value * _COST_SCALE + 0.5)


def _reference_levenshtein(a: str, b: str) -> int:
    """Plain two-row Wagner-Fischer over the characters of ``a`` and ``b``,
    independent of the prepared bit-vector helper the core uses."""
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        current = [i]
        for j, char_b in enumerate(b, start=1):
            current.append(
                min(
                    previous[j - 1] + (char_a != char_b),
                    previous[j] + 1,
                    current[j - 1] + 1,
                )
            )
        previous = current
    return previous[-1]


def _reference_substitution_cost(a: str, b: str, threshold_ppm: int) -> int:
    """The documented thresholded normalized-Levenshtein token cost in parts
    per million: zero for identical tokens, a full gap for a pair the
    threshold rejects, and the rounded normalized distance otherwise."""
    if a == b:
        return 0
    if threshold_ppm == _COST_SCALE:
        return _COST_SCALE
    longest = max(len(a), len(b))
    shortest = min(len(a), len(b))
    if shortest * _COST_SCALE < threshold_ppm * longest:
        return _COST_SCALE
    max_distance = ((_COST_SCALE - threshold_ppm) * longest) // _COST_SCALE
    if max_distance == 0:
        return _COST_SCALE
    distance = _reference_levenshtein(a, b)
    if distance > max_distance:
        return _COST_SCALE
    return (distance * _COST_SCALE + longest // 2) // longest


def _reference_global_cost(
    query: list[str],
    haystack: list[str],
    start: int,
    end: int,
    threshold_ppm: int,
) -> int:
    """The exact global alignment cost of the whole query against
    ``haystack[start:end]`` (unit gaps, thresholded substitutions)."""
    span = haystack[start:end]
    previous = [j * _COST_SCALE for j in range(len(span) + 1)]
    for i, query_token in enumerate(query, start=1):
        current = [i * _COST_SCALE]
        for j, haystack_token in enumerate(span, start=1):
            current.append(
                min(
                    previous[j - 1]
                    + _reference_substitution_cost(query_token, haystack_token, threshold_ppm),
                    previous[j] + _COST_SCALE,
                    current[j - 1] + _COST_SCALE,
                )
            )
        previous = current
    return previous[-1]


def _reference_alignment(
    query: list[str],
    haystack: list[str],
    *,
    token_threshold: float = 0.8,
    min_score: float = 0.0,
) -> tuple[int, int, int] | None:
    """The brute-force answer: enumerate every haystack span, cost it with the
    reference DP, and select ``(cost, span length, start)``. Returns
    ``(start, end, cost_ppm)`` or ``None`` under the public acceptance gate."""
    threshold_ppm = _to_ppm(token_threshold)
    min_score_ppm = _to_ppm(min_score)
    query_cost = len(query) * _COST_SCALE
    best: tuple[int, int, int, int] | None = None
    for start in range(len(haystack) + 1):
        for end in range(start, len(haystack) + 1):
            cost = _reference_global_cost(query, haystack, start, end, threshold_ppm)
            candidate = (cost, end - start, start, end)
            if best is None or candidate[:3] < best[:3]:
                best = candidate
    assert best is not None
    cost, _, start, end = best
    if cost >= query_cost:
        return None
    if (query_cost - cost) * _COST_SCALE < min_score_ppm * query_cost:
        return None
    return start, end, cost


def _assert_matches_reference(
    alignment: tors.TokenAlignment | None,
    query: list[str],
    haystack: list[str],
    *,
    token_threshold: float = 0.8,
    min_score: float = 0.0,
) -> None:
    """Assert the public answer equals the oracle's on span, cost, and score,
    then check the result dict's shape."""
    expected = _reference_alignment(
        query, haystack, token_threshold=token_threshold, min_score=min_score
    )
    if expected is None:
        assert alignment is None, f"expected no alignment, got {alignment}"
        return
    assert alignment is not None, f"expected {expected}, got None"
    assert set(alignment) == {"start", "end", "score", "cost", "operations"}
    start, end, cost_ppm = expected
    assert (alignment["start"], alignment["end"]) == (start, end)
    assert alignment["cost"] == cost_ppm / _COST_SCALE
    assert alignment["score"] == (len(query) * _COST_SCALE - cost_ppm) / (len(query) * _COST_SCALE)
    assert 0.0 < alignment["score"] <= 1.0


def _assert_operations_reconstruct(
    alignment: tors.TokenAlignment,
    query: list[str],
    haystack: list[str],
) -> None:
    """Every operation list must reconstruct the span, consume the whole query
    in order, name the right kind for its token pair, and sum to the
    alignment's cost in exact fixed point."""
    operations = alignment["operations"]
    assert isinstance(operations, list), "include_ops=True must return a list"
    next_query = 0
    next_haystack = alignment["start"]
    total_ppm = 0
    for operation in operations:
        assert set(operation) == {"kind", "query_index", "haystack_index", "cost"}
        kind = operation["kind"]
        if kind == "match":
            assert operation["cost"] == 0.0
            assert operation["query_index"] == next_query
            assert operation["haystack_index"] == next_haystack
            assert query[next_query] == haystack[next_haystack]
            next_query += 1
            next_haystack += 1
        elif kind == "substitute":
            assert 0.0 <= operation["cost"] <= 1.0
            assert operation["query_index"] == next_query
            assert operation["haystack_index"] == next_haystack
            assert query[next_query] != haystack[next_haystack]
            next_query += 1
            next_haystack += 1
        elif kind == "delete":
            assert operation["cost"] == 1.0
            assert operation["query_index"] == next_query
            assert operation["haystack_index"] is None
            next_query += 1
        elif kind == "insert":
            assert operation["cost"] == 1.0
            assert operation["query_index"] is None
            assert operation["haystack_index"] == next_haystack
            next_haystack += 1
        else:
            raise AssertionError(f"unknown operation kind {kind!r}")
        total_ppm += round(operation["cost"] * _COST_SCALE)
    assert next_query == len(query), "every query token must be consumed"
    assert next_haystack == alignment["end"], "operations must end at the span's end"
    assert total_ppm == round(alignment["cost"] * _COST_SCALE), (
        "operation costs must sum to the alignment cost"
    )


# --- known rows -----------------------------------------------------------


class TestKnownRows:
    @pytest.mark.parametrize(
        ("query", "haystack", "kwargs", "expected"),
        [
            # The near-miss boundary token is rejected at the default
            # threshold, so the alignment starts after it instead of
            # swallowing it; deleting "hello" costs one unit.
            (["hello", "quick", "fox"], ["zebra", "quick", "fox"], {}, (1, 3, 1.0)),
            # No positive evidence: deleting the query token costs the same
            # as the rejected substitution.
            (["hello"], ["zebra"], {}, None),
            # A one-digit change in a four-digit year is too large a share of
            # the token at 0.8, and is accepted once the caller lowers the
            # threshold to 0.75.
            (["2024"], ["2025"], {}, None),
            (["2024"], ["2025"], {"token_threshold": 0.75}, (0, 1, 0.25)),
            # A one-character OCR typo in a six-character word.
            (["colour"], ["color"], {}, (0, 1, 0.166667)),
            # A missing leading query token is a deletion.
            (["the", "quick", "brown", "fox"], ["quick", "brown", "fox"], {}, (0, 3, 1.0)),
            # An interior haystack token is an insertion: dropping the leading
            # or trailing match would cost one more deletion.
            (["a", "b", "c", "d"], ["a", "b", "x", "c", "d"], {}, (0, 5, 1.0)),
            # An exact occurrence: the fast path answers cost zero, score one.
            (["quick", "brown", "fox"], ["the", "quick", "brown", "fox", "jumps"], {}, (1, 4, 0.0)),
        ],
        ids=[
            "boundary-token-not-swallowed",
            "no-positive-evidence",
            "four-digit-year-default",
            "four-digit-year-lowered-threshold",
            "ocr-typo",
            "missing-query-token",
            "interior-haystack-token",
            "exact-occurrence",
        ],
    )
    def test_known_row(
        self,
        query: list[str],
        haystack: list[str],
        kwargs: dict[str, float],
        expected: tuple[int, int, float] | None,
    ) -> None:
        alignment = tors.fuzzy_align_tokens(query, haystack, **kwargs)
        if expected is None:
            assert alignment is None
            return
        assert alignment is not None
        start, end, cost = expected
        assert (alignment["start"], alignment["end"]) == (start, end)
        assert alignment["cost"] == cost
        assert alignment["score"] == (len(query) - cost) / len(query)
        assert alignment["operations"] is None
        _assert_matches_reference(alignment, query, haystack, **kwargs)

    def test_exact_match_returns_the_leftmost_occurrence(self) -> None:
        alignment = tors.fuzzy_align_tokens(["a", "b"], ["a", "b", "a", "b"])
        assert alignment == {
            "start": 0,
            "end": 2,
            "score": 1.0,
            "cost": 0.0,
            "operations": None,
        }

    def test_exact_match_fast_path_agrees_with_the_full_dp(self) -> None:
        rows = [
            (["a"], ["a", "b", "a"]),
            (["b", "c"], ["a", "b", "c", "b", "c"]),
            (["x", "y"], ["x", "y"]),
            (["foo", "bar"], ["foo", "bar", "baz", "foo", "bar"]),
        ]
        for query, haystack in rows:
            alignment = tors.fuzzy_align_tokens(query, haystack)
            assert alignment is not None
            assert alignment["cost"] == 0.0
            assert alignment["score"] == 1.0
            _assert_matches_reference(alignment, query, haystack)


class TestDeterministicSelection:
    def test_equal_cost_prefers_the_shorter_span(self) -> None:
        # Deleting "b" and inserting "x" between the two matches both cost one
        # unit, so the shorter span wins.
        alignment = tors.fuzzy_align_tokens(["a", "b"], ["a", "x", "b"])
        assert alignment is not None
        assert (alignment["start"], alignment["end"]) == (0, 1)

    def test_equal_cost_and_length_prefers_the_leftmost_start(self) -> None:
        # Two equally good single-token spans; the leftmost start wins.
        alignment = tors.fuzzy_align_tokens(["colour"], ["color", "color"])
        assert alignment is not None
        assert (alignment["start"], alignment["end"]) == (0, 1)
        assert alignment["score"] == 0.833333


# --- the differential oracle ---------------------------------------------


# Short tokens over a small vocabulary, including a fuzzy pair, a year pair,
# and unrelated words, so the oracle sees acceptances, rejections, and gaps.
_VOCABULARY = ("ab", "abc", "color", "colour", "fox", "hello", "2024", "2025", "zzz")
_TOKEN_LISTS = st.lists(st.sampled_from(_VOCABULARY), max_size=4)


@settings(max_examples=200, deadline=None)
@given(query=_TOKEN_LISTS, haystack=_TOKEN_LISTS)
def test_stage_one_matches_the_brute_force_oracle(query: list[str], haystack: list[str]) -> None:
    alignment = tors.fuzzy_align_tokens(query, haystack)
    _assert_matches_reference(alignment, query, haystack)


@settings(max_examples=200, deadline=None)
@given(
    query=_TOKEN_LISTS,
    haystack=_TOKEN_LISTS,
    token_threshold=st.sampled_from([0.0, 0.75, 0.8, 1.0]),
    min_score=st.sampled_from([0.0, 0.5, 0.75, 1.0]),
)
def test_thresholds_and_min_score_match_the_oracle(
    query: list[str],
    haystack: list[str],
    token_threshold: float,
    min_score: float,
) -> None:
    alignment = tors.fuzzy_align_tokens(
        query, haystack, token_threshold=token_threshold, min_score=min_score
    )
    _assert_matches_reference(
        alignment,
        query,
        haystack,
        token_threshold=token_threshold,
        min_score=min_score,
    )


@settings(max_examples=200, deadline=None)
@given(query=_TOKEN_LISTS, haystack=_TOKEN_LISTS)
def test_operations_match_the_oracle_and_reconstruct_the_span(
    query: list[str], haystack: list[str]
) -> None:
    with_ops = tors.fuzzy_align_tokens(query, haystack, include_ops=True)
    without_ops = tors.fuzzy_align_tokens(query, haystack)
    _assert_matches_reference(with_ops, query, haystack)
    assert (with_ops is None) == (without_ops is None)
    if with_ops is None:
        assert without_ops is None
        return
    assert without_ops is not None
    assert (with_ops["start"], with_ops["end"]) == (without_ops["start"], without_ops["end"])
    assert with_ops["cost"] == without_ops["cost"]
    _assert_operations_reconstruct(with_ops, query, haystack)


# --- threshold and min_score grids ---------------------------------------


class TestThresholdGrid:
    @pytest.mark.parametrize(
        ("token_threshold", "query", "haystack", "expected_cost"),
        [
            # 0.0 is the unthresholded spelling: the token distance is charged
            # at its normalized cost instead of being rejected.
            (0.0, ["2024"], ["2025"], 0.25),
            (0.75, ["2024"], ["2025"], 0.25),
            (0.8, ["2024"], ["2025"], None),
            (1.0, ["2024"], ["2025"], None),
            (0.0, ["colour"], ["color"], 0.166667),
            (0.75, ["colour"], ["color"], 0.166667),
            (0.8, ["colour"], ["color"], 0.166667),
            (1.0, ["colour"], ["color"], None),
        ],
        ids=[
            "year-unthresholded",
            "year-0.75",
            "year-default",
            "year-exact-only",
            "typo-unthresholded",
            "typo-0.75",
            "typo-default",
            "typo-exact-only",
        ],
    )
    def test_threshold_grid(
        self,
        token_threshold: float,
        query: list[str],
        haystack: list[str],
        expected_cost: float | None,
    ) -> None:
        alignment = tors.fuzzy_align_tokens(query, haystack, token_threshold=token_threshold)
        if expected_cost is None:
            assert alignment is None
            return
        assert alignment is not None
        assert alignment["cost"] == expected_cost

    def test_exact_tokens_still_align_at_the_exact_only_threshold(self) -> None:
        alignment = tors.fuzzy_align_tokens(["a", "b"], ["x", "a", "b"], token_threshold=1.0)
        assert alignment is not None
        assert (alignment["start"], alignment["end"]) == (1, 3)
        assert alignment["score"] == 1.0


class TestMinScoreGate:
    def test_min_score_is_inclusive_at_the_exact_boundary(self) -> None:
        # "colour" against "color" costs 166667 ppm, so its score is exactly
        # 0.833333. The comparison is exact fixed point, so a minimum equal to
        # the score is accepted and one part per million above it is not.
        accepted = tors.fuzzy_align_tokens(["colour"], ["color"], min_score=0.833333)
        rejected = tors.fuzzy_align_tokens(["colour"], ["color"], min_score=0.833334)
        assert accepted is not None
        assert accepted["score"] == 0.833333
        assert rejected is None

    def test_a_fuzzy_alignment_below_a_perfect_minimum_is_refused(self) -> None:
        assert tors.fuzzy_align_tokens(["colour"], ["color"], min_score=1.0) is None

    def test_an_exact_alignment_clears_every_valid_minimum(self) -> None:
        alignment = tors.fuzzy_align_tokens(["alpha"], ["alpha"], min_score=1.0)
        assert alignment is not None
        assert alignment["score"] == 1.0


# --- empty input and no evidence -----------------------------------------


class TestEmptyInput:
    def test_empty_query_or_haystack_returns_none(self) -> None:
        assert tors.fuzzy_align_tokens([], ["a"]) is None
        assert tors.fuzzy_align_tokens(["a"], []) is None
        assert tors.fuzzy_align_tokens([], []) is None

    def test_scalar_validation_precedes_the_empty_input_answer(self) -> None:
        # An invalid option is reported even when no alignment work would run.
        with pytest.raises(ValueError, match=r"token_threshold must be in \[0\.0, 1\.0\]"):
            tors.fuzzy_align_tokens([], [], token_threshold=1.5)
        with pytest.raises(ValueError, match=r"min_score must be in \[0\.0, 1\.0\]"):
            tors.fuzzy_align_tokens([], [], min_score=float("nan"))
        with pytest.raises(ValueError, match="deadline_ms must be a positive finite number"):
            tors.fuzzy_align_tokens([], [], deadline_ms=0.0)

    def test_a_zero_score_span_is_not_returned(self) -> None:
        # Deleting the whole query costs exactly len(query) unit gaps, which is
        # not positive evidence for the query.
        assert tors.fuzzy_align_tokens(["hello"], ["zebra"]) is None
        assert tors.fuzzy_align_tokens(["a", "b"], ["c", "d"]) is None


# --- operations and the traceback cap ------------------------------------


class TestOperations:
    def test_operations_are_none_unless_requested(self) -> None:
        query = ["a", "b", "c", "d"]
        haystack = ["a", "b", "x", "c", "d"]
        without_ops = tors.fuzzy_align_tokens(query, haystack)
        assert without_ops is not None
        assert without_ops["operations"] is None
        with_ops = tors.fuzzy_align_tokens(query, haystack, include_ops=True)
        assert with_ops is not None
        assert with_ops["operations"] is not None
        assert [op["kind"] for op in with_ops["operations"]] == [
            "match",
            "match",
            "insert",
            "match",
            "match",
        ]

    def test_exact_fast_path_emits_match_operations_only(self) -> None:
        alignment = tors.fuzzy_align_tokens(["a", "b"], ["x", "a", "b"], include_ops=True)
        assert alignment is not None
        assert alignment["operations"] == [
            {"kind": "match", "query_index": 0, "haystack_index": 1, "cost": 0.0},
            {"kind": "match", "query_index": 1, "haystack_index": 2, "cost": 0.0},
        ]

    def test_a_zero_cost_fuzzy_substitute_is_preserved_in_operations(self) -> None:
        # One edit at this length rounds to zero ppm. It is still a substitute,
        # not a match, and the exact fixed-point cost remains zero.
        base = "a" * (2 * _COST_SCALE + 1)
        near = "b" + base[1:]
        alignment = tors.fuzzy_align_tokens(
            [base], [near], token_threshold=0.999999, include_ops=True
        )
        assert alignment == {
            "start": 0,
            "end": 1,
            "score": 1.0,
            "cost": 0.0,
            "operations": [
                {
                    "kind": "substitute",
                    "query_index": 0,
                    "haystack_index": 0,
                    "cost": 0.0,
                }
            ],
        }
        _assert_operations_reconstruct(alignment, [base], [near])

    def test_long_token_fallback_matches_the_reference_at_the_threshold_grid(self) -> None:
        query = ["🦀" + "ab" * 40 + "XY"]
        haystack = ["🐙" + "ab" * 40 + "YZ"]
        for threshold in (0.0, 0.75, 0.8, 0.99, 1.0):
            alignment = tors.fuzzy_align_tokens(
                query, haystack, token_threshold=threshold, include_ops=True
            )
            _assert_matches_reference(
                alignment, query, haystack, token_threshold=threshold
            )
            if alignment is not None:
                _assert_operations_reconstruct(alignment, query, haystack)

    def test_a_traceback_too_large_to_trace_fails_closed_with_a_kind(self) -> None:
        # (len(query) + 1) * (span length + 1) exceeds the core's 4,194,304
        # cell cap, so the request is refused before allocating. The span
        # itself is still available without operations.
        query = ["a"] * 2_200
        haystack = ["a"] * 1_100 + ["zz"] + ["a"] * 1_099
        span = tors.fuzzy_align_tokens(query, haystack)
        assert span is not None
        assert span["cost"] == 1.0
        with pytest.raises(ValueError, match="include_ops") as exc_info:
            tors.fuzzy_align_tokens(query, haystack, include_ops=True)
        message = str(exc_info.value)
        assert exc_info.value.kind == "traceback_limit_exceeded"
        assert "include_ops=False" in message
        assert "cell limit" in message


# --- deadlines ------------------------------------------------------------


class TestDeadline:
    def test_an_expired_budget_raises_timeout_error(self) -> None:
        with pytest.raises(TimeoutError, match="fuzzy_align_tokens deadline exceeded"):
            tors.fuzzy_align_tokens(["a", "b"], ["a", "x", "b"], deadline_ms=_EXPIRED_DEADLINE_MS)

    def test_a_generous_budget_answers_exactly_like_the_default(self) -> None:
        query = ["colour", "fox"]
        haystack = ["the", "quick", "color", "fox"]
        assert tors.fuzzy_align_tokens(query, haystack, deadline_ms=60_000.0) == (
            tors.fuzzy_align_tokens(query, haystack)
        )

    def test_empty_input_returns_none_even_under_an_expired_budget(self) -> None:
        assert tors.fuzzy_align_tokens([], ["a"], deadline_ms=_EXPIRED_DEADLINE_MS) is None
        assert tors.fuzzy_align_tokens(["a"], [], deadline_ms=_EXPIRED_DEADLINE_MS) is None


# --- the trust boundary ---------------------------------------------------


class TestScalarValidation:
    @pytest.mark.parametrize("option", ["token_threshold", "min_score"])
    @pytest.mark.parametrize(
        "value",
        [float("nan"), float("inf"), float("-inf"), -0.1, 1.1, -1.0],
        ids=["nan", "inf", "neg-inf", "below-range", "above-range", "negative"],
    )
    def test_out_of_range_unit_interval_options_raise_value_error(
        self, option: str, value: float
    ) -> None:
        with pytest.raises(ValueError, match=rf"{option} must be in \[0\.0, 1\.0\]"):
            tors.fuzzy_align_tokens(["a"], ["a"], **{option: value})

    @pytest.mark.parametrize(
        "value",
        [float("nan"), float("inf"), float("-inf"), -1.0, 0.0, -0.001],
        ids=["nan", "inf", "neg-inf", "negative", "zero", "tiny-negative"],
    )
    def test_invalid_deadlines_raise_value_error(self, value: float) -> None:
        with pytest.raises(ValueError, match="deadline_ms must be a positive finite number"):
            tors.fuzzy_align_tokens(["a"], ["a"], deadline_ms=value)

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"token_threshold": "0.8"},
            {"min_score": None},
            {"deadline_ms": "10"},
        ],
        ids=["threshold-str", "min-score-none", "deadline-str"],
    )
    def test_non_numeric_scalar_options_raise_type_error(self, kwargs: dict[str, object]) -> None:
        with pytest.raises(TypeError):
            tors.fuzzy_align_tokens(["a"], ["a"], **kwargs)  # type: ignore[arg-type]

    def test_boundary_values_are_accepted(self) -> None:
        assert tors.fuzzy_align_tokens(["a"], ["a"], token_threshold=0.0, min_score=0.0)
        assert tors.fuzzy_align_tokens(["a"], ["a"], token_threshold=1.0, min_score=1.0)


class TestSequenceValidation:
    @pytest.mark.parametrize(
        ("query", "haystack", "message"),
        [
            ("ab", ["a"], "must be a sequence of str, not a bare str"),
            (["a"], "ab", "must be a sequence of str, not a bare str"),
            (42, ["a"], "must be a sequence of str, not int"),
            (None, ["a"], "must be a sequence of str, not NoneType"),
            ((token for token in "ab"), ["a"], "must be a sequence of str, not generator"),
            ({"a"}, ["a"], "must be a sequence of str, not set"),
            ({"a": 1}, ["a"], "must be a sequence of str, not dict"),
            (b"ab", ["a"], "must be an iterable of str, not a bare bytes"),
        ],
        ids=[
            "bare-str-query",
            "bare-str-haystack",
            "int-query",
            "none-query",
            "generator-query",
            "set-query",
            "mapping-query",
            "bytes-query",
        ],
    )
    def test_non_sequences_raise_type_error(
        self, query: object, haystack: object, message: str
    ) -> None:
        with pytest.raises(TypeError, match=message):
            tors.fuzzy_align_tokens(query, haystack)  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        ("query", "haystack"),
        [
            (["a", 1], ["a"]),
            (["a"], ["a", None]),
        ],
        ids=["non-str-query-item", "non-str-haystack-item"],
    )
    def test_non_str_items_raise_type_error(
        self, query: list[object], haystack: list[object]
    ) -> None:
        with pytest.raises(TypeError):
            tors.fuzzy_align_tokens(query, haystack)  # type: ignore[arg-type]

    def test_lone_surrogates_raise_unicode_encode_error(self) -> None:
        with pytest.raises(UnicodeEncodeError, match="surrogates not allowed"):
            tors.fuzzy_align_tokens(["a\ud800"], ["a"])
        with pytest.raises(UnicodeEncodeError, match="surrogates not allowed"):
            tors.fuzzy_align_tokens(["a"], ["a\ud800"])

    def test_scalar_validation_precedes_the_sequence_walk(self) -> None:
        class Unwalkable(Sequence[str]):
            def __len__(self) -> int:
                return 1

            def __getitem__(self, index: int) -> str:
                raise AssertionError("the sequence must not be walked")

        with pytest.raises(ValueError, match="token_threshold must be in"):
            tors.fuzzy_align_tokens(Unwalkable(), ["a"], token_threshold=2.0)

    def test_custom_sequence_past_the_batch_cap_is_refused(self) -> None:
        cap = 1_000_000

        class OverCap(Sequence[str]):
            def __len__(self) -> int:
                return cap + 1

            def __getitem__(self, index: int) -> str:
                if index > cap:
                    raise IndexError(index)
                return "a"

        with pytest.raises(ValueError, match="query iterable yielded too many items"):
            tors.fuzzy_align_tokens(OverCap(), ["a"])

    def test_any_sequence_of_str_is_accepted(self) -> None:
        assert tors.fuzzy_align_tokens(("a", "b"), ("x", "a", "b"))["start"] == 1
        assert tors.fuzzy_align_tokens(["a"], ["a"]) == tors.fuzzy_align_tokens(("a",), ("a",))

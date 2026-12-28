"""The tors-vs-upstream json_repair wall lane: prove the native port is
faster than the pure-Python oracle it pins, on the same bytes, with the
outputs asserted equal in the same cell.

Every cell is a measurement (min-of-samples wall or thread CPU) plus a differential
correctness assertion: tors.repair_json_loads(raw) ==
json_repair.loads(raw) on the exact benchmark payload, so a perf
comparison can never silently diverge from the parity contract. The
oracle is json_repair at the version pinned in pyproject.toml (the same
pin the parity suite differential-tests against).

Corpus builders mirror benches/json_repair.rs (the Criterion cells) so
the Python lane and the Rust lane measure the same shapes: a
records-array document with escaped prose values, and the fixed
five-defect rotation (dropped brace, unquoted key, single quotes,
dropped comma, truncation) applied to every other record.

The continuation cells sit below both engines' recursion caps (tors
raises past 200 fragments, the oracle past ~165 on the array-merge
chain): the point is a fair wall comparison on inputs both parse. Past
the caps the engines raise (tors ValueError at MAX_NESTING, the oracle
its own ValueError near the interpreter recursion limit): that
both-raise shape is the parity suite's job, not this lane's.
"""

from __future__ import annotations

from collections.abc import Callable
from time import monotonic

import pytest

pytestmark = pytest.mark.timing

pytest.importorskip("json_repair")  # pin: pyproject.toml's json-repair pin (currently 0.64.2)

import json_repair  # noqa: E402
import tors  # noqa: E402
from loop_harness import min_thread_cpu_ms  # noqa: E402

_MIB = 1024 * 1024
_SAMPLES = 5
# tors must beat the oracle by at least 2x (measured ratios 0.02-0.09,
# so the gate has an order of magnitude of headroom on every cell).
_MARGIN = 0.5

# The corpus's fixed note value, mirroring benches/json_repair.rs.
_NOTE_JSON = 'He said \\"replace the gasket\\" and left \\\\ the spec on the shelf.'


def _escape_json_string(s: str) -> str:
    out: list[str] = []
    for c in s:
        out.append({'"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t"}.get(c, c))
    return "".join(out)


def _prose(n: int) -> str:
    sentence = "The quick brown fox jumps over the lazy dog while the crane watches. "
    return (sentence * (n // len(sentence) + 1))[:n]


def _object_json(index: int, defect: int | None) -> str:
    body = _escape_json_string(_prose(256))
    quote = "'" if defect == 2 else '"'
    clean = f'{{"id": {index}, "body": {quote}{body}{quote}, "note": {quote}{_NOTE_JSON}{quote}}}'
    if defect is None:
        return clean
    if defect == 0:  # dropped closing brace
        return clean[:-1]
    if defect == 1:  # unquoted key
        return clean.replace('"id":', "id:", 1)
    if defect == 2:  # single-quoted values
        return clean
    if defect == 3:  # dropped comma
        return clean.replace(', "body":', ' "body":', 1)
    cut = len(clean) * 7 // 8  # mid-object truncation
    return clean[:cut]


def valid_json(target_bytes: int) -> str:
    out = ['{"records": [']
    index = 0
    while sum(len(part) for part in out) < target_bytes:
        if index:
            out.append(",")
        out.append(_object_json(index, None))
        index += 1
    out.append("]}")
    return "".join(out)


def malformed_llm_output(target_bytes: int) -> str:
    out = ['{"records": [']
    index = 0
    while sum(len(part) for part in out) < target_bytes:
        if index:
            out.append(",")
        defect = [0, 1, 2, 3, 4][(index // 2) % 5] if index % 2 == 0 else None
        out.append(_object_json(index, defect))
        index += 1
    out.append("]}")
    return "".join(out)


def _min_wall_ms(op: Callable[[str], object], arg: str) -> float:
    op(arg)
    best = float("inf")
    for _ in range(_SAMPLES):
        started = monotonic()
        op(arg)
        best = min(best, monotonic() - started)
    return best * 1000.0


def _assert_grows_within(
    small: Callable[[], object],
    large: Callable[[], object],
    *,
    allowed: float,
    label: str,
    claim: str,
) -> None:
    """The growth cells' gate: the large size's cost must stay under
    ``allowed`` x the small size's, measured in the calling thread's CPU time
    (``loop_harness.min_thread_cpu_ms``).

    Repair is single-threaded CPU work, so CPU time is the same class the
    wall measures minus the co-tenants: the two sizes were measured in wall
    time before, and at load 89 the 100k lookahead shape's ~17ms side read
    10.1x the ~9ms side against its 3.5x gate with no code change. The CPU
    readings are the shapes' own work (1.1-2.1x for a linear class; ~4x for
    the escaped-delimiter and merge ladders' 4x spans) at any load."""
    small_ms = min_thread_cpu_ms(small, samples=2)
    large_ms = min_thread_cpu_ms(large, samples=2)
    assert large_ms < allowed * small_ms, (
        f"{label}: {large_ms:.2f}ms of CPU vs {small_ms:.2f}ms "
        f"(ratio {large_ms / small_ms:.2f}x, allowed {allowed:.1f}x): {claim}"
    )


def _assert_cell_beats_the_oracle(name: str, raw: str) -> None:
    """One measurement cell: outputs equal, then tors' best wall under the
    margin times the oracle's best wall on the same bytes."""
    tors_value = tors.repair_json_loads(raw, skip_json_loads=True)
    oracle_value = json_repair.loads(raw, skip_json_loads=True)
    assert tors_value == oracle_value, (
        f"{name}: the perf cell's payload diverged from the oracle — the "
        f"comparison is no longer apples-to-apples "
        f"(tors={tors_value!r:.200} oracle={oracle_value!r:.200})"
    )
    tors_ms = _min_wall_ms(lambda p: tors.repair_json(p, skip_json_loads=True), raw)
    oracle_ms = _min_wall_ms(lambda p: json_repair.repair_json(p, skip_json_loads=True), raw)
    assert tors_ms < _MARGIN * oracle_ms, (
        f"{name}: tors {tors_ms:.2f}ms vs oracle {oracle_ms:.2f}ms "
        f"(ratio {tors_ms / oracle_ms:.3f}): the native port lost more than "
        "the margin to the pure-Python oracle"
    )


@pytest.mark.parametrize(
    ("name", "raw"),
    [
        ("valid_fast_1mib", valid_json(1 * _MIB)),
        ("malformed_1mib", malformed_llm_output(1 * _MIB)),
        # The continuation chains, below both caps so both engines return:
        # the array-merge chain (tors caps at 198 fragments, the oracle
        # near ~165) measured at 150.
        ("merge_chain_150", '{"a":[0],' + '["b":[0],' * 150 + "1]"),
        # The comma-merge chain (tors caps at 199 fragments, the oracle at
        # ~330) measured at 150.
        ("comma_chain_150", '{"a":1}' + ', "k":1}' * 150),
        # Same-level sequential merges never accrue depth on either engine;
        # 2_000 past any cap to keep the balanced-continuation path honest.
        ("seq_merges_2k", '{"a":[1]' + ", [2]" * 2_000 + "}"),
        # String-colon objects nested through parse_json's guarded '['
        # branch (the sibling shape that never needed a fix) at 150.
        ("strcolon_150", "[" + '"b": [' * 150),
    ],
    ids=lambda v: v if isinstance(v, str) else "",
)
def test_repair_beats_the_oracle_on_the_same_bytes(name: str, raw: str) -> None:
    _assert_cell_beats_the_oracle(name, raw)


def _seq_merge_payload(count: int) -> str:
    return '{"a":[1]' + ", [2]" * count + "}"


def test_escaped_delimiter_run_scales_linearly_not_quadratically() -> None:
    """The escape normalizer's tail rewrites pop the counter-neutral
    backslash and push the replacement through the incremental
    accumulator bookkeeping (see rewrite_escape_tail's docs), so
    quadrupling the escaped-delimiter count quadruples the work: the
    32k-fragment cost stays within a small factor of 4x the 8k-fragment
    cost. The whole-accumulator rescan this gate pins out was O(n^2):
    16x per quadrupling, ~1.2s at 16k fragments. Machine-speed-immune by
    construction: a ratio of two measurements on the same box, in the
    calling thread's CPU time (see ``_assert_grows_within``)."""
    frag = r"{\"k\": 1}"
    small = "{" + frag * 8_000 + "}"
    large = "{" + frag * 32_000 + "}"
    # Linear scaling: 4x the fragments = 4x the cost; 1.5x slack for cache
    # effects. Quadratic would need 16x and fails loudly.
    _assert_grows_within(
        lambda: tors.repair_json(small, skip_json_loads=True),
        lambda: tors.repair_json(large, skip_json_loads=True),
        allowed=6.0,
        label="the escaped-delimiter run (32k vs 8k fragments)",
        claim="the whole-accumulator rescan is back",
    )


def test_sequential_merge_scales_linearly_not_quadratically() -> None:
    """The array-merge continuation maintains its row-width summary
    incrementally across a same-level merge run (the summary lives in
    parse_object_key's key-scan loop and folds only what each merge
    appends), so quadrupling the merge count quadruples the work: the
    100k-merge cost stays within a small factor of 4x the 25k-merge cost.
    The rescan-the-whole-previous-array-per-merge shape this gate pins out
    was O(M^2): 16x per quadrupling, ~5s at 200k merges from 1.6 MB of
    input. Machine-speed-immune by construction: the assertion is a ratio
    of two measurements on the same box, in the calling thread's CPU time
    (see ``_assert_grows_within``)."""
    small = _seq_merge_payload(25_000)
    large = _seq_merge_payload(100_000)
    # Linear scaling: 4x the merges = 4x the cost; 1.5x slack for cache
    # effects. Quadratic would need 16x and fails loudly.
    _assert_grows_within(
        lambda: tors.repair_json(small, skip_json_loads=True),
        lambda: tors.repair_json(large, skip_json_loads=True),
        allowed=6.0,
        label="the sequential merge run (100k vs 25k merges)",
        claim="the per-merge row-width rescan is back",
    )


def _minus_run_payload(count: int) -> str:
    """One object whose value is a punctuation-dense number run: every
    '-' is a number char that is not an exponent sign, so the run only
    ends at the closing brace."""
    return '{"k": 1' + "-1" * count + "}"


def test_punctuation_dense_number_run_scales_linearly_not_quadratically() -> None:
    """parse_number's run loop checks each '+'/'-' against the previously
    EMITTED char, a constant-time byte peek (the accumulation is ASCII
    only), so quadrupling the run quadruples the work. The gate pins out
    any per-sign rescan of the accumulated text: a stateful walk like the
    streaming lane's ``rev().find`` over underscores is not foldable to
    O(1) by the optimizer and would read 16x per quadrupling. Machine
    speed-immune by construction: a ratio of two measurements on the same
    box, in the calling thread's CPU time (see ``_assert_grows_within``),
    and the exact deterministic outputs are asserted before the timing
    gate."""
    small = _minus_run_payload(25_000)
    large = _minus_run_payload(100_000)
    # Deterministic exact outputs first: the run ends on a digit (no
    # trailing rollback), so the whole shape comes back as the fallback
    # range string.
    assert tors.repair_json_loads(small, skip_json_loads=True) == {
        "k": "1" + "-1" * 25_000
    }
    assert tors.repair_json_loads(large, skip_json_loads=True) == {
        "k": "1" + "-1" * 100_000
    }
    # Linear scaling: 4x the run = 4x the cost; 1.5x slack for cache
    # effects. Quadratic would need 16x and fails loudly.
    _assert_grows_within(
        lambda: tors.repair_json(small, skip_json_loads=True),
        lambda: tors.repair_json(large, skip_json_loads=True),
        allowed=6.0,
        label="the punctuation-dense number run (4x the run)",
        claim="the per-sign rescan of the accumulated number text is back",
    )


# The lookahead-shape section: the seven adversarial classes the
# lookahead-memo work fixed (per-shape wall bounds and oracle-pinned
# outputs live in test_json_repair_native's TestRobustness; these are the
# scaling gates: the class, not the instance). Every cell must stay
# linear in its input, so doubling the input may at most double the wall
# plus measurement slack; a quadratic regression was ~4x per doubling and
# fails outright. Known and deliberately ungated: the duplicate-key
# splice (`'[{' + '"a":1 '*n + '}]'`) is still O(n^2) due to Vec<char>
# insert memmove; a ratio gate here would fail today.

_LOOKAHEAD_SHAPES: list[tuple[str, Callable[[int], str], Callable[[int], object]]] = [
    (
        "array_close_run",
        lambda n: '["' + "]" * n + '" x',
        lambda n: ["]" * n, "x"],
    ),
    (
        "backslash_run_before_close",
        lambda n: '["' + "]" * n + '\\\\" x',
        lambda n: [("]" * n) + '" x'],
    ),
    (
        "interleaved_close_escape_run",
        lambda n: '["' + ("]" + "\\\\") * n + '" x',
        lambda n: [("]" + "\\") * (n - 1) + "]" + '" x'],
    ),
    (
        "objval_close_run_with_gap",
        lambda n: '{"a": "' + "}" * n + '"' + "y" * n + '"z',
        lambda n: {"a": ("}" * n) + '"' + ("y" * n) + '"z'},
    ),
    (
        "regex_class_quote_run",
        lambda n: '{"a": "[' + 'x"' * n + '"}',
        lambda n: {"a": "[" + ('x"' * n)},
    ),
    (
        "object_key_colon_run",
        lambda n: "{" + "a:b," * n + "}",
        lambda n: {"a": "b"},
    ),
    (
        "internal_quote_run_in_array",
        lambda n: '["' + 'a"' * n + '"]',
        lambda n: ['a"' * n],
    ),
]


@pytest.mark.parametrize(
    ("name", "build", "pin"),
    _LOOKAHEAD_SHAPES,
    ids=[name for name, _, _ in _LOOKAHEAD_SHAPES],
)
def test_adversarial_lookahead_shapes_stay_linear(
    name: str, build: Callable[[int], str], pin: Callable[[int], object]
) -> None:
    """Doubling the input must ~double the cost on every fixed quadratic
    class: the memoized lookaheads, the incremental escape-tail rewrite,
    the pairing-walk outcome cache, and the lazy whitespace probe are all
    amortized-O(1) per event, so any superlinear creep is a regression of
    the class, not noise (measured in the calling thread's CPU time, so a
    co-tenant stall cannot read as growth; see
    ``_assert_grows_within``). The in-cell verdict pins are the shapes'
    oracle-pinned outputs, so a fast-but-wrong scan can never pass on the
    growth ratio alone."""
    small, large = build(50_000), build(100_000)
    assert tors.repair_json_loads(small, skip_json_loads=True) == pin(50_000)
    assert tors.repair_json_loads(large, skip_json_loads=True) == pin(100_000)
    _assert_grows_within(
        lambda: tors.repair_json(small, skip_json_loads=True),
        lambda: tors.repair_json(large, skip_json_loads=True),
        allowed=3.5,
        label=f"the {name} lookahead shape (2n vs n)",
        claim="the shape grew superlinearly (linear is ~2x, quadratic ~4x)",
    )

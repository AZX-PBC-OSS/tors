"""The chunk_text overlap path's bounded-work contract: the overlap-heavy
whitespace-run shape (a long blank-line run under a budget with
``overlap = max_chars - 1``) must stay within a small linear factor of a
zero-overlap partition that emits the SAME number of windows, and its cost
per window must stay flat as the text grows.

The shape that went quadratic: on ``"\\n" * n`` every newline is its own
word segment, so the snap target ``chunk_end - overlap`` lands one
codepoint past the current window's start and ``start`` advances one
cluster per iteration, ~n windows. Each window's cut ends on a
trailing-whitespace run the trim then walked back cluster by cluster
(the ``trimmed_end`` walk in ``src/chunk_impl.rs``), O(the run behind the
window) per window: O(n^2) overall. The trim is now a precomputed
per-cluster prefix lookup (``grapheme_boundary_whitespace``'s
``last_non_ws_end``, one O(1) lookup per cut), so the whole call is the
segmentation walk plus O(n log n) window arithmetic, the same class the
zero-overlap partition already pays.

Measured through the public API (min-of-5 after warmup, Linux, CPython
3.12, otherwise-idle box), ``chunk_text("\\n" * n, n // 2, overlap=n // 2 - 1)``:

    n=20_000   51.0 ms  ->  3.0 ms   (~17x)
    n=40_000  180.8 ms  ->  6.1 ms   (~30x)
    n=80_000 709.6 ms  -> 12.5 ms   (~57x)
    n=160_000    n/a     -> 28.2 ms   (pre-fix projects ~2.8 s)

per-doubling wall ratios 3.55-3.92x before (quadratic), 2.03-2.26x after
(linear); the chunk spans are identical before and after (the same
``n - max_chars + 1`` windows), so this is purely a cost-shape fix.

The bounded-work cell divides by the zero-overlap partition of the SAME
text at ``max_chars = 2``: it emits ``n // 2`` chunks against the ladder's
``n // 2 + 1``, so both sides pay the same segmentation walk and
materialize the same number of Python spans, and the ratio isolates the
overlap path's own per-window add-on (the snap arithmetic plus the O(1)
trim). The same-size partition at ``max_chars = n // 2`` it used to divide
by emits TWO spans against the ladder's 100,001 at the pinned size: its
wall is the ~3 ms segmentation floor, a sub-scheduler-slice measurement,
while the ladder's ~24 ms spans ~8 slices, so that ratio compared Python
span materialization against segmentation. Measured 7.25-7.91x across
repeated runs on a 16-core aarch64 macOS box (CPython 3.14), where the
earlier measurement's two-span base timed 4.6-7.4 ms against the same
~24 ms ladder and so read the lower 4.45-5.02x band: the gate had 1-10%
headroom here, and the ladder side inflating alone (36 ms against a clean
3 ms base) broke it. On the same-window base both sides are multi-slice
floors that inflate together: the same box measured 2.05-2.22 across
repeated runs, 2.13-2.19 under 20 saturating spinner processes.

The scaling cell counts WINDOWS, not pairs: it runs the small size's
ladder four times per sample, so both sides process ~400,000 windows and
span the same wall (measured ~96 ms against ~112 ms), and the compared
per-window costs inflate together. A ratio between a 24 ms pair and a
112 ms pair is duration-asymmetric instead: under the same 24-spinner
saturation that comparison read 4.4-8.8x growth in all three samples
while the 200k factor itself held 2.0-2.1x, growth that is not there.

Both cells are ratio-shaped on purpose (never absolute times): each
side is divided by a same-process measurement of the same work class, so
a shared-runner slowdown inflates both together (the load-fair pattern
test_performance.py's chunking cells and test_grounded_performance.py's
linear-shape cells use). Both pass on their first clean window over up to
3 measurements (``loop_harness.first_clean_ratio``), so one scheduler hit
retries while a real cost regression dirties every window.
"""

from __future__ import annotations

import pytest

import tors
from loop_harness import first_clean_ratio, min_wall_ms

_PINNED_SIZE = 200_000
_SCALED_SIZE = 800_000
# One scaled-size ladder per this many small ones, so both sides process
# ~400,000 windows and span the same wall, hence the same exposure to
# co-tenant preemption (header). Derived, not restated: the sizes alone
# decide it.
_SMALL_REPEATS = _SCALED_SIZE // _PINNED_SIZE

# The zero-overlap base's budget: one chunk per two codepoints, so a run of
# n codepoints yields n // 2 chunks -- the ladder's own window count.
_SAME_WINDOW_MAX_CHARS = 2

# The bounded-work gate at the pinned size: ~1.8x above the ~2.1x measured
# band, so a per-window add-on that doubles fails while scheduler
# granularity on either side does not.
_BOUNDED_FACTOR = 4.0

# The per-window growth gate as the text quadruples: a flat per-window cost
# measures ~1.15x; the pre-fix quadratic grew it ~4x.
_PER_WINDOW_GROWTH = 2.0


def _shape(n: int) -> tuple[str, int]:
    """The pathological shape at size ``n``: a pure whitespace run and a
    half-text budget, with the caller's own ``overlap = max_chars - 1``
    (the window advance collapses to one cluster per iteration, so every
    window's cut sits on the whole run behind it)."""
    return "\n" * n, n // 2


def _run(n: int) -> list[tuple[int, int]]:
    text, m = _shape(n)
    return tors.chunk_text(text, m, overlap=m - 1)


def _same_window_base(n: int) -> list[tuple[int, int]]:
    text, _m = _shape(n)
    return tors.chunk_text(text, _SAME_WINDOW_MAX_CHARS)


def _overlap_walls_ms(n: int) -> list[float]:
    """Both sides' walls at ``n`` -- the overlap ladder and the same-window
    zero-overlap base -- min-of-5 after warmup in this process (the suite's
    load-fair primitive, ``loop_harness.min_wall_ms``)."""
    text, m = _shape(n)
    overlap_ms = min_wall_ms(lambda: tors.chunk_text(text, m, overlap=m - 1), samples=5)
    base_ms = min_wall_ms(lambda: tors.chunk_text(text, _SAME_WINDOW_MAX_CHARS), samples=5)
    return [overlap_ms, base_ms]


def _per_window_us(n: int, repeats: int) -> float:
    """The ladder's wall per window at size ``n``, in microseconds, with
    the call repeated ``repeats`` times per sample (min-of-5 after one
    warmup, the suite's load-fair primitive). The window count the divisor
    uses is the ladder's own ``n - n // 2 + 1`` (the contract
    ``_assert_overlap_contract`` pins at every size)."""
    text, m = _shape(n)

    def run() -> None:
        for _ in range(repeats):
            tors.chunk_text(text, m, overlap=m - 1)

    wall_ms = min_wall_ms(run, samples=5)
    return wall_ms * 1e3 / (repeats * (n - m + 1))


def _assert_overlap_contract(chunks: list[tuple[int, int]], n: int) -> None:
    """The overlap contract on the whitespace-run shape, asserted in-cell
    so a cost regression can never be confused with a semantics change:
    the full window count, every window within budget, starts strictly
    advancing, consecutive windows genuinely sharing content."""
    m = n // 2
    assert len(chunks) == n - m + 1
    for start, end in chunks:
        assert 0 < end - start <= m
    for (prev_start, prev_end), (next_start, next_end) in zip(chunks, chunks[1:], strict=False):
        assert next_start > prev_start, "starts must strictly advance"
        assert next_end > prev_end, "ends must strictly advance"
        assert prev_start < next_start < prev_end, "no shared content"


def _assert_same_window_pair(n: int) -> None:
    """The timed pair really is window-for-window comparable: the ladder's
    exact full set of windows (``_assert_overlap_contract``) against the
    base's ``n // 2`` chunks, one per two codepoints. Without that parity
    the ratio would quietly stop measuring the per-window add-on (the
    output-cardinality confound the same-window base exists to remove)."""
    overlap = _run(n)
    _assert_overlap_contract(overlap, n)
    base = _same_window_base(n)
    assert len(base) == n // _SAME_WINDOW_MAX_CHARS, len(base)
    assert len(overlap) == len(base) + 1, (len(overlap), len(base))


@pytest.mark.timing
def test_high_overlap_stays_within_a_linear_factor_of_no_overlap() -> None:
    """The bounded-work cell: at a fixed size, the overlap-heavy call's
    wall must stay within a small factor of the same-window zero-overlap
    partition measured in the same process. Both sides pay the same
    segmentation walk and materialize the same number of spans; the
    overlap path's own add-on is the per-window snap arithmetic, O(1) per
    window post-fix, so the factor sits ~2.1 (measured 2.05-2.22 across
    repeated runs, 2.13-2.19 under saturation; header). The pre-fix trim
    walk made the overlap side quadratic (measured 528-594x in all three
    samples against an output-identical walk-back build of this API,
    red-proofed): a superlinear add-on blows through the 4.0x gate, and a
    per-window constant that merely doubles trips it too.
    Load robustness (tests/loop_harness.py): both sides are multi-slice
    floors that inflate together, and the cell passes on the first clean
    window over up to 3 (first_clean_ratio, samples=3), so one scheduler hit
    neither sets a side's minimum nor fails the cell."""
    _assert_same_window_pair(_PINNED_SIZE)

    def check(walls: list[float]) -> None:
        factor = walls[0] / walls[1]
        assert factor < _BOUNDED_FACTOR, (
            f"overlap wall {factor:.1f}x the same-window zero-overlap base "
            f"(flat post-fix band ~2.1x, gate {_BOUNDED_FACTOR:.1f}x): the "
            "overlap path grew a per-window cost that scales with the text"
        )

    first_clean_ratio(
        lambda: _overlap_walls_ms(_PINNED_SIZE),
        check,
        samples=3,
        label="the overlap bounded-work ratio",
    )


@pytest.mark.timing
def test_high_overlap_whitespace_run_stays_linear_across_sizes() -> None:
    """The scaling curve, load-fair: the ladder's cost PER WINDOW must stay
    flat as the text quadruples, with the small size's ladder run four
    times so both sides process ~400,000 windows and span the same wall
    (header). Post-fix the per-window cost grows ~1.15x from 200k to 800k
    (the ladder's total wall grows ~4.6x for 4x the windows, its span
    materialization constant), gate 2.0x. The pre-fix trim walk grew the
    per-window cost with the text: a walk-back build of this API read
    62us -> 263us in a single draw of these same quantities (4.25x, far
    outside the gate), and the former build's overlap-to-partition ratio
    grew 212x -> 843x over 50k -> 200k, so any per-window cost that scales
    with the text behind the window trips this. Load robustness
    (tests/loop_harness.py): equal-span sides plus first_clean_ratio over up to
    3 samples."""
    _assert_overlap_contract(_run(_PINNED_SIZE), _PINNED_SIZE)
    _assert_overlap_contract(_run(_SCALED_SIZE), _SCALED_SIZE)

    def measure() -> tuple[float, float]:
        return (
            _per_window_us(_PINNED_SIZE, _SMALL_REPEATS),
            _per_window_us(_SCALED_SIZE, 1),
        )

    def check(costs: tuple[float, float]) -> None:
        small_us, large_us = costs
        assert large_us < _PER_WINDOW_GROWTH * small_us, (
            f"per-window cost grew {small_us:.0f}us -> {large_us:.0f}us as the text "
            f"quadrupled (flat post-fix at ~1.15x, gate {_PER_WINDOW_GROWTH:.1f}x): "
            "the overlap path's per-window cost scales with the text"
        )

    first_clean_ratio(measure, check, samples=3, label="the overlap scaling curve", unit="us")


def test_whitespace_run_overlap_windows_are_exact_at_pin_size() -> None:
    """The exact-output anchor the cost fix must not move: at a size small
    enough to read whole, the overlap-heavy whitespace run is the full
    ladder of m+1 windows, (i, i + m) for every i, with the final window
    running to the text's end. The trim rewrite is output-identical to the
    walk-back it replaced (pinned exhaustively Rust-side, prefix against
    walk-back over every span); this anchors the same guarantee at the
    Python boundary, on the exact shape the scaling cells time."""
    n, m = 40, 20
    assert _run(n) == [(i, min(i + m, n)) for i in range(n - m + 1)]


def test_mixed_whitespace_and_content_overlap_windows_are_exact() -> None:
    """The trim's corners at the Python boundary: CRLF pairs (an
    all-whitespace cluster trim_end removes whole), a whitespace-only
    interior span (emitted untrimmed, the documented exception), word and
    sentence cuts, exact outputs the O(1) trim must reproduce unchanged
    from the walk-back era."""
    cases = [
        ("a\r\nb. c\r d\ne", 3, 0, "word", [(0, 1), (1, 4), (4, 7), (7, 10), (10, 12)]),
        ("a\r\nb. c\r d\ne", 3, 1, "word", [(0, 1), (1, 4), (3, 5), (4, 7), (7, 10), (9, 12)]),
        ("a\r\nb. c\r d\ne", 5, 1, "word", [(0, 5), (4, 7), (6, 10), (9, 12)]),
        ("a\r\nb. c\r d\ne", 5, 4, "sentence", [(0, 1), (1, 3), (3, 7), (7, 12)]),
        ("aaaa    bbbb", 3, 2, "sentence", [(0, 3), (3, 4), (4, 7), (7, 10), (10, 12)]),
        ("aaaa    bbbb", 5, 0, "word", [(0, 4), (4, 8), (8, 12)]),
        ("aaaa    bbbb", 8, 7, "word", [(0, 4), (4, 12)]),
        (
            "the cat sat on the mat today",
            8,
            1,
            "word",
            [(0, 7), (4, 11), (8, 14), (12, 18), (15, 22), (22, 28)],
        ),
        (
            "the cat sat on the mat today",
            5,
            0,
            "sentence",
            [(0, 5), (5, 10), (10, 14), (14, 18), (18, 22), (22, 27), (27, 28)],
        ),
    ]
    for text, max_chars, overlap, boundary, expected in cases:
        got = tors.chunk_text(text, max_chars, overlap=overlap, boundary=boundary)
        assert got == expected, f"{text!r} m={max_chars} ov={overlap} {boundary}"

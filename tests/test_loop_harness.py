"""The harness's own teeth, proved mechanically (the suite's red-side
discipline): every helper in tests/loop_harness.py must FAIL on a
deliberately dirty op, so a future refactor of the harness cannot silently
disarm the cells that lean on it.

- ``assert_heartbeat_clean`` red side: a GIL-held whole-text C call
  (``re.sub`` over a large string, the suite's documented red side) blocks
  the loop for its whole duration, reads ratio ~1.0, and must fail the
  assert in every sample.
- ``assert_bounded`` red side: a deliberately slow op (a sleep-injected
  call, the scratch-copy regression injection) blows the ceiling in every
  sample and must fail; the same op with the sleep removed passes, proving
  the failure is the wall, not the wrapper.
- ``first_clean`` red side: a check that never passes fails with every
  sample's detail; a check that passes on a later sample returns that
  sample's result (the retry discipline itself).
- ``min_thread_cpu_ms``: descheduled wall time must not move the reading,
  while four times the on-CPU work must, so the primitive cannot silently
  degrade into a wall measurement.
- The all-samples-dirty verdict's starvation discriminator
  (``_gap_was_starved``, the 2026-10 CI flake class): a window the loop
  thread spent runnable-but-unrun (runner starvation) is excused; a window
  it spent futex-blocked while the worker burned the CPU (the GIL) still
  fails; the surviving GIL-signature windows are convicted only when the
  idle-loop control (tier 3) stays free. All branches pinned below.
"""

from __future__ import annotations

import asyncio
import re
import threading
import time
from collections.abc import Callable

import pytest

import loop_harness
import tors  # noqa: F401 -- the harness's subjects are tors ops in the real cells
from loop_harness import (
    _CONTROL_WINDOW_S,
    assert_bounded,
    assert_grows_within,
    assert_growth_within,
    assert_heartbeat_clean,
    first_clean,
    first_clean_ratio,
    gap_and_wall,
    min_process_cpu_ms,
    min_thread_cpu_ms,
    min_thread_cpu_pair_ms,
    min_wall_pair_ms,
)


class _FakeClock:
    """The harness's measurement boundary, doubled: the ops under test
    advance ``now``, so the timing arithmetic is verified without sleeps or
    runner load."""

    def __init__(self) -> None:
        self.now = 0.0
        self.cpu = 0.0

    def monotonic(self) -> float:
        return self.now

    def thread_time(self) -> float:
        return self.cpu


@pytest.mark.timing
def test_heartbeat_measurement_sees_a_gil_held_pass() -> None:
    """Red side: a pure-Python CPU loop in a thread holds the GIL; the
    heartbeat must see it (measured: worst gap ~= the whole wall, ratio
    ~1.0, every sample -- the loop thread cannot tick while the C call
    holds the GIL, a guarantee of Python's GIL semantics, not of load) --
    the measurement every all-samples-dirty verdict convicts on. The
    VERDICT-level conviction of that shape (every sample dirty -> raise,
    with the starvation excuses disarmed) is pinned deterministically by
    ``test_the_control_arbitrates_gil_signature_windows_only_when_it_loses``
    (canned GIL-signature samples against a free control): under a
    saturated runner the loop thread's OWN wakeup latency is the runner's,
    and no in-process verdict can convict a shape the runner can forge on
    the very thread that runs the verdict (the doctrine: a saturated box
    cannot judge a wall ratio)."""

    def gil_held_c_call() -> str:
        return re.sub("x", "y", "x" * 30_000_000)

    def measure() -> tuple[float, float, float, float, float]:
        return gap_and_wall(lambda: asyncio.to_thread(gil_held_c_call))

    def check(sample: tuple[float, float, float, float, float]) -> None:
        worst, wall, *_ = sample
        assert wall > 0 and worst / wall >= 0.9, (
            f"the GIL-held red side measured a tick during the hold "
            f"({worst * 1000:.0f}ms of a {wall * 1000:.0f}ms wall): the "
            "measurement cannot see a held GIL, so every verdict built on "
            "it is blind (tests/loop_harness.py)"
        )

    first_clean(measure, check, samples=3, label="the GIL-held measurement")


@pytest.mark.timing
def test_bounded_wall_fails_a_sleep_injected_op_and_passes_the_fast_one() -> None:
    """Red side: the deliberate-regression injection (a sleep inside the
    measured call) must fail ``assert_bounded`` in every sample; the same
    call without the sleep must pass the same ceiling, so the failure is
    the wall and not the wrapper."""
    calls = {"n": 0}

    def slow() -> int:
        calls["n"] += 1
        time.sleep(0.02)
        return calls["n"]

    with pytest.raises(AssertionError, match="every one over"):
        assert_bounded(slow, 0.005, samples=3, label="the sleep-injected call")
    assert calls["n"] == 3, "the red side must have drawn all three samples"

    fast = assert_bounded(lambda: 7, 0.005, samples=3, label="the fast call")
    assert fast == 7


def test_bounded_wall_propagates_an_unexpected_exception_immediately() -> None:
    """An exception the cell did not expect (anything but the expected
    deadline abort) is a correctness failure, not a slow sample: it must
    propagate on the first sample, not be retried into a wall verdict."""

    def broken() -> None:
        raise RuntimeError("not the expected exception")

    with pytest.raises(RuntimeError, match="not the expected exception"):
        assert_bounded(broken, 5.0, samples=3)


def test_first_clean_retries_until_clean_and_reports_every_dirty_sample() -> None:
    """The retry discipline: pass on the first clean sample and return its
    result; when no sample is clean, raise with every sample's detail."""
    attempts = {"n": 0}

    def flaky() -> float:
        attempts["n"] += 1
        return float(attempts["n"])

    def clean_on_third(value: float) -> None:
        assert value >= 3.0, f"attempt {value:.0f} was below the bar"

    assert first_clean(flaky, clean_on_third, samples=3, label="the retry") == 3.0
    assert attempts["n"] == 3

    with pytest.raises(AssertionError, match="dirty in every one of 2 samples") as miss:
        first_clean(lambda: 1.0, clean_on_third, samples=2, label="the always-dirty cell")
    assert "sample 1/2" in str(miss.value) and "sample 2/2" in str(miss.value)


@pytest.mark.timing
def test_gap_and_wall_measures_a_blocking_call_honestly() -> None:
    """The measurement primitive: a blocking ``time.sleep`` in the loop's
    own task shows up as the worst gap and the wall (a green-side sanity
    anchor for the two asserts above), and its tick-less window carries the
    starvation signature (a sleep burns no process CPU and leaves the loop
    thread never-runnable -- the discriminator the all-samples-dirty
    verdicts judge)."""
    worst, wall, gap_cpu, _cpu_share, _gap_wait = gap_and_wall(lambda: time.sleep(0.05))
    assert wall >= 0.05, wall
    assert worst >= 0.05, worst
    assert gap_cpu < 0.5 * worst, (
        f"a pure sleep's blocked window burned {gap_cpu * 1e3:.1f}ms of CPU on a "
        f"{worst * 1e3:.0f}ms gap: the CPU account is not measuring the window"
    )


@pytest.mark.timing
def test_heartbeat_verdict_excuses_a_starved_block_and_keeps_the_gil_teeth() -> None:
    """The harness's own pin of the 2026-10 CI flake class (the 99-100%-blocked
    failures on diffs with zero code change, tests/test_gil_release.py and
    tests/test_score_fusion.py's aio twin): the verdict discriminates the
    ways a tick-less window happens.

    green (the starvation class): a whole-wall block whose window burned no
    process CPU -- the runner's freeze signature, every sample -- is the
    saturated-runner case the plain pass-on-first-clean retry exhausts, and
    the verdict excuses it with a printed record instead of failing a diff
    with no code change. ``time.sleep`` on the loop's own task is the
    deterministic stand-in for the saturated runner: ratio ~1.0 in every
    sample (the exact CI shape) with the CPU account at ~0 and the loop
    thread never runnable (the starvation signature), reproducibly, with no
    synthetic load.

    green (the wall-pin class, the second under-load class the suite's own
    x20-under-load gate found): a CPU-burning block whose ratio HELD -- a
    wall-clock spin on the loop's task over a long healthy tail misses the
    100ms ceiling in every sample at a ~6% ratio, which the accounts alone
    would call the GIL (the window burns) -- and the verdict excuses it as
    the advisory wall pin it is, because the ratio against the operation's
    own wall held.

    red (the teeth): kept by ``test_heartbeat_measurement_sees_a_gil_held_pass``
    above -- a GIL-held ``re.sub`` burns the process CPU through the very
    window whose ticks went missing while the loop thread never ran
    runnable, the combination only a GIL hold produces, and no amount of
    runner load explains it away."""
    assert_heartbeat_clean(lambda: time.sleep(0.02), samples=2)

    def wall_pin_blocker() -> object:
        async def run() -> None:
            end = time.monotonic() + 0.13  # a CPU-burning stall on the loop's task
            while time.monotonic() < end:
                pass
            await asyncio.sleep(2.0)  # the healthy wall the ratio judges against

        return run()

    assert_heartbeat_clean(wall_pin_blocker, samples=2)


def test_the_control_arbitrates_gil_signature_windows_only_when_it_loses(monkeypatch) -> None:
    """Tier 3's own pin (the x20-under-load finding: the heartbeat thread's
    wakeup tail reaches every thread under saturation, so GIL-signature
    windows -- ticks missing while the worker burns CPU -- are also produced
    by plain scheduler starvation, including in the no-ratio cells): the
    GIL-signature strikes are convicted only on a box whose idle-loop
    control stays free.

    green (the control loses): three GIL-signature windows (ratio ~1.0, burn
    at the process's own rate) whose idle-loop control cannot beat the
    smallest one -- the wakeup tail reaches the control too, the box cannot
    judge a wall ratio, and the verdict excuses with a record instead of
    failing a diff with no code change.

    red (the teeth): the same three windows on a box whose idle loop holds
    the ping floor -- the control stays free while the subject's windows
    went tick-less and CPU-burning, the combination only a GIL hold
    produces, and the verdict must fail loudly."""
    calls: list[object] = []

    def fake_control_loses(op: Callable[[], object]) -> tuple[float, float, float, float, float]:
        calls.append(op)
        if len(calls) <= 3:
            return (0.5, 0.5, 0.45, 0.95, 0.0)  # ratio ~1.0, burn at the process's own rate
        return (0.6, _CONTROL_WINDOW_S, 0.0, 0.0, 0.0)  # the control: the idle loop can't tick

    monkeypatch.setattr(loop_harness, "gap_and_wall", fake_control_loses)
    assert_heartbeat_clean(lambda: None, samples=3)
    assert len(calls) == 4, calls  # three subject samples + the one control window

    calls.clear()

    def fake_control_free(op: Callable[[], object]) -> tuple[float, float, float, float, float]:
        calls.append(op)
        if len(calls) <= 3:
            return (0.5, 0.5, 0.45, 0.95, 0.0)
        return (0.011, _CONTROL_WINDOW_S, 0.0, 0.0, 0.0)  # the control holds the ping floor

    monkeypatch.setattr(loop_harness, "gap_and_wall", fake_control_free)
    with pytest.raises(AssertionError, match="missed the heartbeat budgets"):
        assert_heartbeat_clean(lambda: None, samples=3)


def test_the_no_schedstat_saturation_floor_excuses_a_cpu_starved_box_and_keeps_the_teeth(
    monkeypatch,
) -> None:
    """The no-runqueue-account fallback's saturation floor: a GIL-signature
    window in the contention band (ratio 0.56) measured while the box left
    the process under ``_SATURATED_CPU_SHARE`` of a core is excused as
    runner CPU starvation; the same window with a full core still convicts
    against a free control; and a whole-wall hold (ratio 0.90) still
    convicts even on a saturated box."""
    monkeypatch.setattr(
        loop_harness,
        "gap_and_wall",
        lambda op: (0.058, 0.104, 0.020, 0.40, -1.0),
    )
    assert_heartbeat_clean(lambda: None, samples=2)

    monkeypatch.setattr(
        loop_harness,
        "gap_and_wall",
        lambda op: (0.058, 0.104, 0.050, 0.95, -1.0),
    )
    monkeypatch.setattr(loop_harness, "_idle_loop_control_gap", lambda: 0.011)
    with pytest.raises(AssertionError, match="missed the heartbeat budgets"):
        assert_heartbeat_clean(lambda: None, samples=2)

    monkeypatch.setattr(
        loop_harness,
        "gap_and_wall",
        lambda op: (0.450, 0.500, 0.180, 0.40, -1.0),
    )
    with pytest.raises(AssertionError, match="missed the heartbeat budgets"):
        assert_heartbeat_clean(lambda: None, samples=2)


def test_ceiling_only_opt_out_keeps_runqueue_excuse_without_saturation_excuse() -> None:
    """The shared starvation arbiter's ceiling-only policy: a no-schedstat
    window in the processor contention band is excused as runner CPU
    starvation by default, but ceiling-only cells pass
    ``allow_saturation_excuse=False`` because their magnitude gate, not a
    ratio band, is the detach check. The loop thread's own runqueue account
    still excuses a runnable-but-unrun window under that opt-out."""
    saturation_window = (0.058, 0.104, 0.020, 0.40, -1.0)
    assert loop_harness._gap_was_starved(saturation_window)
    assert not loop_harness._gap_was_starved(
        saturation_window, allow_saturation_excuse=False
    )

    runqueue_window = (0.058, 0.104, 0.010, 0.95, 0.040)
    assert loop_harness._gap_was_starved(runqueue_window, allow_saturation_excuse=False)


def test_the_thread_cpu_measurement_ignores_time_the_thread_did_not_run(monkeypatch) -> None:
    """``min_thread_cpu_ms`` reads the thread clock, not the wall clock:
    time descheduled advances only the wall, while four times the on-CPU work
    advances the result fourfold. The doubled clock makes that contract
    independent of cold-draw CPU frequency and runner load."""
    clock = _FakeClock()
    monkeypatch.setattr(loop_harness, "time", clock)

    def burn() -> None:
        clock.cpu += 0.002

    def descheduled() -> None:
        burn()
        clock.now += 0.05

    alone_ms = min_thread_cpu_ms(burn, samples=1, warmup=0)
    quad_ms = min_thread_cpu_ms(
        lambda: [burn() for _ in range(4)], samples=1, warmup=0
    )
    descheduled_ms = min_thread_cpu_ms(descheduled, samples=1, warmup=0)

    assert (alone_ms, quad_ms, descheduled_ms) == pytest.approx((2.0, 8.0, 2.0))


def test_growth_gate_fails_a_superlinear_pair_and_passes_a_linear_one(
    monkeypatch,
) -> None:
    """``assert_grows_within`` measures the pair with
    ``min_thread_cpu_pair_ms`` (warmup, calibration, then equal-span samples)
    and judges the ratio with the shared message, while
    ``assert_growth_within`` judges an already-measured pair: a linear 4x pair
    passes a 6x gate, and a 10x pair fails with its label."""
    clock = _FakeClock()
    monkeypatch.setattr(loop_harness, "time", clock)
    calls = {"small": 0, "large": 0}

    def small() -> None:
        calls["small"] += 1
        clock.cpu += 0.001

    def linear_large() -> None:
        calls["large"] += 1
        clock.cpu += 0.004

    assert_grows_within(
        small,
        linear_large,
        allowed=6.0,
        label="the linear shape",
        claim="the shape regressed",
        samples=2,
    )
    # Warmup plus calibration draw per side, then 2 samples x 4 repeats of small.
    assert calls == {"small": 11, "large": 5}

    def superlinear_large() -> None:
        clock.cpu += 0.010

    with pytest.raises(AssertionError) as raised:
        assert_grows_within(
            small,
            superlinear_large,
            allowed=6.0,
            label="the superlinear shape",
            claim="the shape regressed",
            samples=2,
        )
    assert str(raised.value) == (
        "the superlinear shape: 10.00ms of CPU vs 1.00ms "
        "(ratio 10.00x, allowed 6.0x): the shape regressed"
    )

    with pytest.raises(AssertionError):
        assert_growth_within(
            2.0,
            20.0,
            allowed=6.0,
            label="the measured pair",
            claim="the shape regressed",
        )


def test_the_thread_cpu_measurement_stops_the_clock_before_tearing_the_result_down(
    monkeypatch,
) -> None:
    """``min_thread_cpu_ms`` measures the CALL, not the caller's teardown, and
    keeps at most one sample's result alive at a time: the closing
    ``time.thread_time()`` read happens strictly before the result's
    ``__del__``, and each sample's result is destroyed before the next sample
    runs, so the ``Py_DECREF`` cascade and allocator work of discarding a large
    return value never land in the measured window or stack across samples.
    The doubled clock and a result that records its own lifecycle pin the order
    deterministically (warmup=0, samples=2, no sleeps, no load): a spelling
    that discards the result inside the timed window fires ``__del__`` between
    the two clock reads, and one that retains results across samples exceeds a
    peak live count of 1."""
    events: list[str] = []
    state = {"created": 0, "live": 0, "max_live": 0}

    class RecordingClock(_FakeClock):
        def thread_time(self) -> float:
            events.append("clock")
            return self.cpu

    class Result:
        def __init__(self) -> None:
            state["created"] += 1
            self.tag = state["created"]
            state["live"] += 1
            state["max_live"] = max(state["max_live"], state["live"])
            events.append(f"init:{self.tag}")

        def __del__(self) -> None:
            state["live"] -= 1
            events.append(f"del:{self.tag}")

    monkeypatch.setattr(loop_harness, "time", RecordingClock())

    min_thread_cpu_ms(Result, samples=2, warmup=0)

    assert events == [
        "clock",
        "init:1",
        "clock",
        "del:1",
        "clock",
        "init:2",
        "clock",
        "del:2",
    ], events
    assert state["live"] == 0
    assert state["max_live"] == 1


@pytest.mark.timing
def test_the_process_cpu_measurement_captures_worker_thread_cpu_and_ignores_sleep() -> None:
    """``min_process_cpu_ms`` sums CPU burned on a spawned worker thread
    (unlike ``min_thread_cpu_ms``, which only sees the joining caller's
    near-zero CPU) while excluding pure wall-clock sleep."""

    def burn_on_worker(iterations: int) -> None:
        def work() -> None:
            total = 0
            for index in range(iterations):
                total += (index * 31) ^ (index >> 3)
            assert total >= 0

        worker = threading.Thread(target=work)
        worker.start()
        worker.join()

    def sleep_only() -> None:
        time.sleep(0.03)

    iterations = 400_000
    worker_process_ms = min_process_cpu_ms(burn_on_worker, iterations, samples=2, warmup=1)
    worker_thread_ms = min_thread_cpu_ms(burn_on_worker, iterations, samples=2, warmup=1)
    sleep_process_ms = min_process_cpu_ms(sleep_only, samples=1, warmup=0)

    assert worker_process_ms > 5.0, (
        f"expected measurable worker-thread CPU, got {worker_process_ms:.2f}ms"
    )
    assert worker_process_ms > 3.0 * worker_thread_ms, (
        f"process CPU ({worker_process_ms:.2f}ms) must capture worker-thread CPU "
        f"that thread CPU ({worker_thread_ms:.2f}ms) misses"
    )
    assert sleep_process_ms < 5.0, (
        f"30ms wall-clock sleep should burn negligible process CPU, got {sleep_process_ms:.2f}ms"
    )


def test_pair_wall_repeats_the_short_side_to_the_long_side_span(monkeypatch) -> None:
    """The equal-span contract, pinned on a doubled clock (the harness's
    measurement boundary): the short side runs ``long/short`` times per
    sample and the returned small wall is its per-call average, so a
    caller's growth ratio is the ops' cost ratio rather than the repeat
    count times it — and an equal-span pair cannot be skewed by the two
    sides covering different walls."""
    clock = _FakeClock()
    monkeypatch.setattr(loop_harness, "time", clock)
    calls = {"small": 0, "large": 0}

    def small() -> None:
        calls["small"] += 1
        clock.now += 0.002

    def large() -> None:
        calls["large"] += 1
        clock.now += 0.008

    small_ms, large_ms = min_wall_pair_ms(small, large, samples=2)

    assert (small_ms, large_ms) == pytest.approx((2.0, 8.0))
    # One warmup draw + two calibration draws per side, then 2 samples x 4 repeats.
    assert calls["small"] == 11, calls["small"]
    assert calls["large"] == 5, calls["large"]


def test_pair_wall_repeats_the_second_side_when_it_is_shorter(monkeypatch) -> None:
    """Equal-span measurement does not depend on argument order: when the
    second operation is faster, it is the one repeated to the first one's
    span, while both returned walls remain per-call costs."""
    clock = _FakeClock()
    monkeypatch.setattr(loop_harness, "time", clock)
    calls = {"small": 0, "large": 0}

    def small() -> None:
        calls["small"] += 1
        clock.now += 0.008

    def large() -> None:
        calls["large"] += 1
        clock.now += 0.002

    small_ms, large_ms = min_wall_pair_ms(small, large, samples=2)

    assert (small_ms, large_ms) == pytest.approx((8.0, 2.0))
    assert calls["small"] == 5, calls["small"]
    # One warmup draw + two calibration draws, then 2 samples x 4 repeats.
    assert calls["large"] == 11, calls["large"]


def test_thread_cpu_pair_repeats_the_short_side_to_the_long_side_span(
    monkeypatch,
) -> None:
    """The equal-span thread-CPU contract, pinned on a doubled clock: the
    short side runs ``long/short`` times per sample and the returned small
    reading is its per-call average, while wall-clock descheduling does not
    move either reading."""
    clock = _FakeClock()
    monkeypatch.setattr(loop_harness, "time", clock)
    calls = {"small": 0, "large": 0}

    def small() -> None:
        calls["small"] += 1
        clock.cpu += 0.002
        clock.now += 0.05

    def large() -> None:
        calls["large"] += 1
        clock.cpu += 0.008
        clock.now += 0.01

    small_ms, large_ms = min_thread_cpu_pair_ms(small, large, samples=2)

    assert (small_ms, large_ms) == pytest.approx((2.0, 8.0))
    # One warmup draw + two calibration draws per side, then 2 samples x 4 repeats.
    assert calls["small"] == 11, calls["small"]
    assert calls["large"] == 5, calls["large"]


def test_thread_cpu_pair_repeats_the_second_side_when_it_is_shorter(
    monkeypatch,
) -> None:
    """Equal-span thread-CPU measurement is argument-order independent: the
    faster second operation is repeated while both returned values remain
    per-call costs."""
    clock = _FakeClock()
    monkeypatch.setattr(loop_harness, "time", clock)
    calls = {"small": 0, "large": 0}

    def small() -> None:
        calls["small"] += 1
        clock.cpu += 0.008

    def large() -> None:
        calls["large"] += 1
        clock.cpu += 0.002

    small_ms, large_ms = min_thread_cpu_pair_ms(small, large, samples=2)

    assert (small_ms, large_ms) == pytest.approx((8.0, 2.0))
    assert calls["small"] == 5, calls["small"]
    assert calls["large"] == 11, calls["large"]


def test_ratio_cell_keeps_its_teeth_on_a_stable_dirty_measurement() -> None:
    """The unjudgeable-runner verdict's red side: a measurement whose own
    draws agree (a stable superlinear shape) must raise, never be excused."""
    stable = iter([10.0, 40.0, 10.4, 41.0, 9.8, 39.0])

    def measure() -> list[float]:
        return [next(stable), next(stable)]

    def check(walls: list[float]) -> None:
        assert walls[1] < 3.0 * walls[0], walls

    with pytest.raises(AssertionError, match="dirty in every one of 3 samples"):
        first_clean_ratio(measure, check, samples=3, label="the stable dirty cell")


def test_ratio_cell_does_not_let_an_unstable_pair_hide_a_stable_regression() -> None:
    """Each independent pair keeps its own red side: a stable superlinear
    pair must still raise when a different pair's runner noise is severe
    enough to excuse that pair."""
    measurements = iter(
        [
            [10.0, 40.0, 3.0, 30.0],
            [10.0, 40.0, 13.0, 33.0],
            [10.0, 40.0, 12.0, 31.0],
        ]
    )

    def check(walls: list[float]) -> None:
        small, large = walls
        assert large < 3.0 * small, walls

    with pytest.raises(AssertionError, match="dirty in every one of 3 samples"):
        first_clean_ratio(
            lambda: next(measurements),
            check,
            samples=3,
            label="the mixed stability cell",
        )


def test_ratio_cell_can_excuse_an_unstable_pair_beside_a_clean_pair(recwarn) -> None:
    """A clean pair does not block the visible runner verdict for an
    independent pair whose own draws swing past the judging spread."""
    measurements = iter(
        [
            [10.0, 10.0, 3.0, 30.0],
            [10.0, 10.0, 13.0, 33.0],
            [10.0, 10.0, 12.0, 31.0],
        ]
    )

    def check(walls: list[float]) -> None:
        small, large = walls
        assert large < 2.0 * small, walls

    first_clean_ratio(
        lambda: next(measurements),
        check,
        samples=3,
        label="the partly unjudgeable cell",
    )

    messages = [str(warning.message) for warning in recwarn]
    assert len(messages) == 1, messages
    assert "4.3x on side 2" in messages[0]


def test_ratio_cell_rejects_a_nested_measurement_with_a_naming_error() -> None:
    """A measure that hands the cell pairs of numbers instead of one draw per
    side would otherwise die inside the disagreement verdict (tuple-vs-float).
    Reject it at the measurement boundary with an error that names the
    flattening, before judging or excusing anything."""

    def measure() -> list[tuple[float, float]]:
        return [(10.0, 50.0)]

    with pytest.raises(TypeError, match="every measured draw must be a number"):
        first_clean_ratio(measure, lambda _walls: None, samples=1, label="the nested cell")


def test_ratio_cell_excuses_a_measurement_the_runner_cannot_judge(recwarn) -> None:
    """The green side of the same verdict: when one side's OWN draws swing
    by more than the judging spread across the samples, the ratio compares
    two process states rather than two sizes, so the cell is excused with a
    visible warning instead of failing a diff with no code change. The
    record carries the caller's measurement unit."""
    swinging = iter([3.0, 30.0, 13.0, 33.0, 12.0, 31.0])

    def measure() -> list[float]:
        return [next(swinging), next(swinging)]

    def check(walls: list[float]) -> None:
        assert walls[1] < 2.0 * walls[0], walls

    first_clean_ratio(measure, check, samples=3, label="the swinging cell", unit="us")

    messages = [str(warning.message) for warning in recwarn]
    assert len(messages) == 1, messages
    assert "cannot judge a wall ratio" in messages[0]
    assert "4.3x on side 0 (3.0-13.0us)" in messages[0]

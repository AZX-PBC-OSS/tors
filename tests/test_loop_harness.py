"""Red-side and contract proofs for the shared timing harness.

The live measurement primitives and gates are pinned here without sleeps
where possible, with the timing-marked cells covering wall and CPU
measurement directly:

- ``min_thread_cpu_ms`` and ``min_thread_cpu_pair_ms``: doubled-clock tests
  pin teardown order, descheduling independence, equal-span repetition, and
  argument-order symmetry; a timing cell shows descheduled wall time does not
  move the thread-CPU reading while four times the on-CPU work does.
- ``min_process_cpu_ms``: a timing cell pins worker-thread CPU capture and
  wall-clock sleep exclusion.
- ``min_process_cpu_per_call_ms``: deterministic tests pin coarse-clock
  zero-delta rejection with adaptive batching recovery on a 1/700-tick clock
  and the bounded-growth batch cap.
- ``assert_loop_stays_responsive`` / ``assert_heartbeat_clean``: a GIL-held
  whole-text C call blocks the loop for its whole duration and must fail;
  canned measurement samples in this module pin the all-samples-dirty
  verdict's wall-pin, runner-starvation, GIL/advisory-band, idle-loop-control,
  and ceiling-only tiers through the public verdict entry points.
- ``assert_bounded``: a deliberately slow op blows the ceiling in every
  sample and must fail, while the removed sleep passes; unexpected exceptions
  propagate immediately.
- ``run_in_fresh_interpreter``: deterministic contract tests pin the
  prefixed interpreter launch with argv payload, successful stdout return,
  the neutral wall-clock hang-guard diagnostic's bytes/str/invalid-UTF-8/
  missing stream decoding, and the non-zero-exit report.
- ``first_clean`` / ``first_clean_ratio``: a check that never passes fails
  with every sample's detail; retry, unstable-runner warning, stable-regression
  conviction, and nested-measurement rejection are pinned here.
- ``assert_grows_within``, ``assert_growth_within``, and
  ``assert_linear_growth``: superlinear pairs fail and linear or
  shared-slowdown pairs pass on a doubled clock. The scaling-gate red proofs
  for ``assert_grows_linearly``, ``assert_process_cpu_grows_linearly``, and
  ``assert_linear_sweep`` live in ``tests/test_scaling_pins.py``.
"""

from __future__ import annotations

import asyncio
import re
import subprocess
import sys
import threading
import time
from collections.abc import Callable

import pytest

import loop_harness
import tors  # noqa: F401 -- the harness's subjects are tors ops in the real cells
from loop_harness import (
    CONTROL_WINDOW_S,
    assert_bounded,
    assert_grows_within,
    assert_growth_within,
    assert_heartbeat_clean,
    assert_linear_growth,
    assert_loop_stays_responsive,
    first_clean,
    first_clean_ratio,
    gap_and_wall,
    min_process_cpu_ms,
    min_process_cpu_per_call_ms,
    min_thread_cpu_ms,
    min_thread_cpu_pair_ms,
    run_in_fresh_interpreter,
)


class _FakeClock:
    """The harness's measurement boundary, doubled: the ops under test
    advance ``now``, so the timing arithmetic is verified without sleeps or
    runner load."""

    def __init__(self, slowdown: float = 1.0) -> None:
        self.now = 0.0
        self.cpu = 0.0
        self.slowdown = slowdown

    def monotonic(self) -> float:
        return self.now * self.slowdown

    def thread_time(self) -> float:
        return self.cpu * self.slowdown


class _CannedMeasurement:
    """A canned measurement boundary: the first ``samples`` calls return the
    subject's account tuple, and later calls are the idle-loop control's."""

    def __init__(
        self,
        strike: tuple[float, float, float, float, float],
        *,
        samples: int,
        control_gap: float,
    ) -> None:
        self.strike = strike
        self.samples = samples
        self.control_gap = control_gap
        self.subject_calls = 0
        self.control_calls = 0

    async def __call__(self, op: Callable[[], object]) -> tuple[float, float, float, float, float]:
        if self.subject_calls < self.samples:
            self.subject_calls += 1
            return self.strike
        self.control_calls += 1
        return (self.control_gap, CONTROL_WINDOW_S, 0.0, 0.0, 0.0)


def _span_ops(
    clock: _FakeClock,
    *,
    field: str,
    first_cost: float,
    second_cost: float,
    wall_drift: tuple[float, float] = (0.0, 0.0),
) -> tuple[Callable[[], None], Callable[[], None], list[tuple[str, float]]]:
    """Two ops that advance ``field`` by fixed costs and record the measured
    span of each call as ``(side, span)``."""
    events: list[tuple[str, float]] = []

    def make(side: str, cost: float, drift: float) -> Callable[[], None]:
        def op() -> None:
            start = getattr(clock, field)
            setattr(clock, field, start + cost)
            clock.now += drift
            events.append((side, getattr(clock, field) - start))

        return op

    first_drift, second_drift = wall_drift
    return (
        make("small", first_cost, first_drift),
        make("large", second_cost, second_drift),
        events,
    )


def _assert_pair_blocks_cover_equal_spans(events: list[tuple[str, float]]) -> None:
    """Group calls into contiguous same-side blocks and compare the final two.

    Each caller draws one reported sample, so those blocks are the measured
    pair. Warmup and calibration blocks cannot satisfy the equal-span contract.
    """
    blocks: list[tuple[str, float]] = []
    for side, span in events:
        if blocks and blocks[-1][0] == side:
            blocks[-1] = (side, blocks[-1][1] + span)
        else:
            blocks.append((side, span))
    (left_side, left_span), (right_side, right_span) = blocks[-2:]
    assert left_side != right_side
    assert left_span == pytest.approx(right_span), (
        f"the measured pair did not cover equal spans on both sides: {blocks}"
    )


def _patch_canned_measurement(
    monkeypatch: pytest.MonkeyPatch,
    strike: tuple[float, float, float, float, float],
    *,
    samples: int,
    control_gap: float = 0.011,
) -> _CannedMeasurement:
    measurement = _CannedMeasurement(strike, samples=samples, control_gap=control_gap)
    monkeypatch.setattr(loop_harness, "gap_and_wall_during", measurement)
    return measurement


def test_fresh_interpreter_returns_stdout_and_passes_payload_as_argv(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, object] = {}

    def ok_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0, stdout="OK\n", stderr="")

    monkeypatch.setattr(subprocess, "run", ok_run)

    assert run_in_fresh_interpreter("print('OK')\n", "payload", timeout=12.5) == "OK\n"
    assert seen["cmd"] == [
        sys.executable,
        "-c",
        "import tors\nprint('OK')\n",
        "payload",
    ]
    kwargs = seen["kwargs"]
    assert isinstance(kwargs, dict)
    assert kwargs["timeout"] == 12.5


@pytest.mark.parametrize(
    ("stdout", "stderr", "expected_stdout", "expected_stderr"),
    [
        pytest.param(
            b"partial stdout\n",
            b"partial stderr\n",
            "partial stdout\n",
            "partial stderr\n",
            id="bytes",
        ),
        pytest.param(
            "partial stdout\n",
            "partial stderr\n",
            "partial stdout\n",
            "partial stderr\n",
            id="text",
        ),
        pytest.param(
            b"stdout \xff tail\n",
            b"\xfe stderr\n",
            "stdout \ufffd tail\n",
            "\ufffd stderr\n",
            id="invalid-utf8",
        ),
        pytest.param(None, None, "<unavailable>", "<unavailable>", id="missing"),
    ],
)
def test_fresh_interpreter_timeout_diagnostic_decodes_streams_without_claiming_a_regression(
    monkeypatch: pytest.MonkeyPatch,
    stdout: bytes | str | None,
    stderr: bytes | str | None,
    expected_stdout: str,
    expected_stderr: str,
) -> None:
    def timeout_run(
        cmd: list[str], **kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(
            cmd=cmd, timeout=kwargs["timeout"], output=stdout, stderr=stderr
        )

    monkeypatch.setattr(subprocess, "run", timeout_run)

    with pytest.raises(AssertionError) as exc_info:
        run_in_fresh_interpreter("print('partial')\n", timeout=30.0)

    message = str(exc_info.value)
    assert "did not finish within the 30s wall-clock hang guard" in message
    assert "a hang or a heavily loaded runner" in message
    assert f"stdout:\n{expected_stdout}" in message
    assert f"stderr:\n{expected_stderr}" in message
    assert "regressed" not in message


def test_fresh_interpreter_nonzero_exit_reports_captured_streams(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failed_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd, 7, stdout="out line\n", stderr="Traceback: boom\n"
        )

    monkeypatch.setattr(subprocess, "run", failed_run)

    with pytest.raises(AssertionError) as exc_info:
        run_in_fresh_interpreter("raise RuntimeError('boom')\n", timeout=30.0)

    message = str(exc_info.value)
    assert "fresh interpreter failed (rc=7)" in message
    assert "stdout:\nout line\n" in message
    assert "stderr:\nTraceback: boom\n" in message
    assert "did not finish within" not in message


@pytest.mark.timing
def test_heartbeat_measurement_sees_a_gil_held_pass() -> None:
    """Red side: a whole-text C call in a thread holds the GIL; the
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
    """The idle-loop control's own pin: GIL-signature windows are convicted
    only on a box whose idle-loop control stays free.

    green (the control loses): three GIL-signature windows (ratio ~1.0, burn
    at the process's own rate) whose idle-loop control cannot beat the
    smallest one -- the wakeup tail reaches the control too, the box cannot
    judge a wall ratio, and the verdict excuses with a record instead of
    failing a diff with no code change.

    red (the teeth): the same three windows on a box whose idle loop holds
    the ping floor -- the control stays free while the subject's windows
    went tick-less and CPU-burning, the combination only a GIL hold
    produces, and the verdict must fail loudly."""
    measurement = _patch_canned_measurement(
        monkeypatch, (0.5, 0.5, 0.45, 0.95, 0.0), samples=3, control_gap=0.6
    )
    asyncio.run(assert_loop_stays_responsive(lambda: asyncio.sleep(0), samples=3))
    assert measurement.subject_calls == 3
    assert measurement.control_calls == 1

    measurement = _patch_canned_measurement(
        monkeypatch, (0.5, 0.5, 0.45, 0.95, 0.0), samples=3, control_gap=0.011
    )
    with pytest.raises(AssertionError, match="missed the heartbeat budgets"):
        asyncio.run(assert_loop_stays_responsive(lambda: asyncio.sleep(0), samples=3))
    assert measurement.control_calls == 1


def test_the_no_schedstat_saturation_floor_excuses_a_cpu_starved_box_and_keeps_the_teeth(
    monkeypatch,
) -> None:
    """The no-runqueue-account fallback's saturation floor: any window
    measured while the box left the process under ``SATURATED_CPU_SHARE`` of
    a core is the runner's CPU starvation, whatever its gap/wall ratio -- a
    starved loop thread can miss every tick across the whole wall (the
    observed saturated-runner shapes: ratio 0.86 and 1.00 windows). The same
    window on a box that gave the process a full core still convicts against
    a free control."""
    for strike in (
        (0.058, 0.104, 0.020, 0.40, -1.0),
        (0.450, 0.500, 0.180, 0.40, -1.0),
        (0.087, 0.101, 0.062, 0.67, -1.0),
        (0.126, 0.126, 0.064, 0.51, -1.0),
    ):
        measurement = _patch_canned_measurement(monkeypatch, strike, samples=2)
        asyncio.run(assert_loop_stays_responsive(lambda: asyncio.sleep(0), samples=2))
        assert measurement.control_calls == 0

    measurement = _patch_canned_measurement(
        monkeypatch, (0.058, 0.104, 0.050, 0.95, -1.0), samples=2
    )
    with pytest.raises(AssertionError, match="missed the heartbeat budgets"):
        asyncio.run(assert_loop_stays_responsive(lambda: asyncio.sleep(0), samples=2))
    assert measurement.control_calls == 1


def test_ceiling_only_opt_out_keeps_runqueue_excuse_without_saturation_excuse(
    monkeypatch,
) -> None:
    """The shared starvation arbiter's ceiling-only policy: a no-schedstat
    window in the processor contention band is excused as runner CPU
    starvation for a ratio cell, but ceiling-only cells disable that
    saturation excuse because their magnitude gate, not a ratio band, is the
    detach check. The loop thread's own runqueue account still excuses a
    runnable-but-unrun window under that opt-out."""
    saturation_window = (0.110, 0.190, 0.050, 0.40, -1.0)
    measurement = _patch_canned_measurement(monkeypatch, saturation_window, samples=2)
    asyncio.run(
        assert_loop_stays_responsive(
            lambda: asyncio.sleep(0), ratio_budget=0.50, samples=2
        )
    )
    assert measurement.control_calls == 0

    measurement = _patch_canned_measurement(monkeypatch, saturation_window, samples=2)
    with pytest.raises(AssertionError, match="magnitude bound"):
        asyncio.run(
            assert_loop_stays_responsive(
                lambda: asyncio.sleep(0), ratio_budget=None, samples=2
            )
        )
    assert measurement.control_calls == 0

    runqueue_window = (0.110, 0.190, 0.010, 0.95, 0.045)
    measurement = _patch_canned_measurement(monkeypatch, runqueue_window, samples=2)
    asyncio.run(
        assert_loop_stays_responsive(
            lambda: asyncio.sleep(0), ratio_budget=None, samples=2
        )
    )
    assert measurement.control_calls == 0


def test_all_samples_dirty_verdict_excuses_wall_pins_and_starvation(monkeypatch) -> None:
    """Tier 1 and tier 2 deterministic pins: a window that held its ratio
    budget and missed only the ceiling is a wall pin, and a tick-less window
    whose loop thread was runqueue-starved or whose process burned no CPU
    carries the runner's signature. Both are excused without consulting the
    idle-loop control."""
    measurement = _patch_canned_measurement(
        monkeypatch, (0.12, 2.0, 0.01, 0.01, 0.0), samples=2
    )
    asyncio.run(assert_loop_stays_responsive(lambda: asyncio.sleep(0), samples=2))
    assert measurement.control_calls == 0

    for strike in (
        (0.5, 0.5, 0.05, 0.95, 0.3),
        (0.5, 0.5, 0.0, 0.0, 0.0),
    ):
        measurement = _patch_canned_measurement(monkeypatch, strike, samples=2)
        asyncio.run(assert_loop_stays_responsive(lambda: asyncio.sleep(0), samples=2))
        assert measurement.control_calls == 0


def test_ceiling_only_cells_keep_their_magnitude_gate_on_saturated_hosts(
    monkeypatch,
) -> None:
    """A ceiling-only cell must not turn a partial GIL hold into runner
    starvation merely because the host is saturated: its magnitude gate is
    the detach check, so the contention-band excuse belongs to ratio cells."""
    for control_gap in (0.011, 0.50):
        measurement = _patch_canned_measurement(
            monkeypatch,
            (0.110, 0.190, 0.050, 0.40, -1.0),
            samples=2,
            control_gap=control_gap,
        )
        with pytest.raises(AssertionError, match="magnitude bound"):
            asyncio.run(
                assert_loop_stays_responsive(
                    lambda: asyncio.sleep(0), ratio_budget=None, samples=2
                )
            )
        assert measurement.control_calls == 0


def test_the_advisory_band_magnitude_gate_convicts_a_lost_detach(
    monkeypatch,
) -> None:
    """The advisory-band magnitude gate's own pin, with canned samples: an
    unconditional verdict would excuse GIL-signature strikes in advisory
    cells, so a fully-lost detach on a ceiling-only member
    (``chunk_text``, 437-477ms blocked, ratio 1.00, every sample, ~40x the
    cell's 10-13ms band) passed. The gate closes it; these canned samples
    pin both directions without re-measuring.

    red (the lost-detach shape): a no-ratio cell whose by-design band is the
    13.1ms floor: whole-wall GIL-signature strikes sit ~33x past the 4x-band
    gap bound and must raise, budget level notwithstanding.

    green (the stretched band): a no-ratio cell with a big by-design band
    (50ms): a 150ms GIL-signature strike is 3x the band, inside the 4x
    bound, so the advisory excuse applies.

    red (the ratio axis): a 0.90-budget plain-``Vec`` list cell (band ratio
    0.80, gap top 174.7ms): a strike at ratio 0.95 is past max(0.90, 1.15 x
    0.80) = 0.92 and raises even though its gap is inside the gap bound.

    green (the ratio axis, in-band): the same dense-class cell with the
    strike at ratio 0.915, inside the (0.90, 0.92) window the bound keeps
    open, is excused as the band stretching.

    The low-share cases carry ``gap_wait = 0.0``: they model the
    schedstat-available account (the loop thread futex-blocked on the GIL
    while the process-CPU burn matches its share), where the no-schedstat
    saturation excuse does not apply. On a kernel without the runqueue
    account, a low-share window is excused as CPU starvation regardless of
    ratio (``test_the_no_schedstat_saturation_floor_...``)."""

    def set_case(
        strike: tuple[float, float, float, float, float], *, control_gap: float = 0.011
    ) -> _CannedMeasurement:
        return _patch_canned_measurement(
            monkeypatch, strike, samples=3, control_gap=control_gap
        )

    set_case((0.437, 0.45, 0.43, 0.95, 0.0))
    with pytest.raises(AssertionError, match="magnitude bound"):
        asyncio.run(
            assert_loop_stays_responsive(
                lambda: asyncio.sleep(0), ratio_budget=None, band_top_s=0.0131
            )
        )

    set_case((0.150, 0.40, 0.13, 0.90, 0.0))
    asyncio.run(
        assert_loop_stays_responsive(
            lambda: asyncio.sleep(0), ratio_budget=None, band_top_s=0.050
        )
    )

    set_case((0.190, 0.20, 0.18, 0.95, 0.0))
    with pytest.raises(AssertionError, match="magnitude bound"):
        asyncio.run(
            assert_loop_stays_responsive(
                lambda: asyncio.sleep(0),
                ratio_budget=0.90,
                band_top_s=0.1747,
                band_ratio_top=0.80,
            )
        )

    set_case((0.183, 0.20, 0.17, 0.95, 0.0))
    asyncio.run(
        assert_loop_stays_responsive(
            lambda: asyncio.sleep(0),
            ratio_budget=0.90,
            band_top_s=0.1747,
            band_ratio_top=0.80,
        )
    )

    measurement = set_case((0.4036, 0.4911, 0.0427, 0.145, 0.0))
    asyncio.run(
        assert_loop_stays_responsive(
            lambda: asyncio.sleep(0),
            ratio_budget=0.80,
            band_top_s=0.0284,
            band_ratio_top=0.74,
        )
    )
    assert measurement.control_calls == 0

    measurement = set_case((0.4036, 0.4911, 0.35, 0.85, 0.0))
    with pytest.raises(AssertionError, match="magnitude bound"):
        asyncio.run(
            assert_loop_stays_responsive(
                lambda: asyncio.sleep(0),
                ratio_budget=0.80,
                band_top_s=0.0284,
                band_ratio_top=0.74,
            )
        )
    assert measurement.control_calls == 0

    set_case((0.4036, 0.4911, 0.42, 0.95, 0.0))
    with pytest.raises(AssertionError, match="magnitude bound"):
        asyncio.run(
            assert_loop_stays_responsive(
                lambda: asyncio.sleep(0),
                ratio_budget=0.80,
                band_top_s=0.0284,
                band_ratio_top=0.74,
            )
        )

    measurement = set_case((0.484, 0.4911, 0.071, 0.145, 0.0))
    with pytest.raises(AssertionError, match="magnitude bound"):
        asyncio.run(
            assert_loop_stays_responsive(
                lambda: asyncio.sleep(0),
                ratio_budget=0.80,
                band_top_s=0.0284,
                band_ratio_top=0.74,
            )
        )
    assert measurement.control_calls == 1

    measurement = set_case((0.484, 0.4911, 0.071, 0.145, 0.0), control_gap=0.50)
    asyncio.run(
        assert_loop_stays_responsive(
            lambda: asyncio.sleep(0),
            ratio_budget=0.80,
            band_top_s=0.0284,
            band_ratio_top=0.74,
        )
    )
    assert measurement.control_calls == 1


def test_the_rank_fuse_aio_boundary_ratio_binds_the_advisory_band(
    monkeypatch,
) -> None:
    """The rank_fuse aio twin's pinned parameter combination, with canned
    samples (no wall-clock measurement): ``ratio_budget=0.80`` with
    ``band_ratio_top=0.85 / 1.15``, ``band_top_s=0.170``,
    ``abs_ceiling_s=0.400``, ``samples=4``. The combination makes the shared
    gate compute max(0.80, 1.15 x (0.85 / 1.15)) == 0.85 exactly in IEEE-754
    float64, pinning the twin's advisory ratio bound strictly at 0.85 -- the
    bare final-sample allowance the twin consolidated from.

    green (band stretch): a non-starved GIL-signature strike at ratio 0.849
    stays inside the 0.85 bound and is excused as the by-design band
    stretching, without consulting the idle-loop control.

    red (the teeth): the same GIL-signature strike at ratio 0.85 -- the
    bound itself -- and at 0.8505 sit INSIDE the gap band (4 x 170ms =
    680ms), so the ratio axis alone convicts: a strike at or past the old
    allowance still raises after every one of the 4 samples is dirty. The
    0.95 CPU share keeps the no-schedstat saturation excuse disarmed, so
    the strike carries the true GIL signature (the burn matching the
    process's own share, the loop thread futex-blocked)."""

    def set_case(ratio: float) -> _CannedMeasurement:
        # A 0.5s wall puts every ratio here past both budgets (the 0.400s
        # ceiling and the 0.80 ratio budget) while keeping every gap inside
        # the gap band, so the ratio axis is the only axis in play; the burn
        # (0.40s of a 0.95-share window) matches the process's own rate, the
        # GIL signature's account shape.
        return _patch_canned_measurement(
            monkeypatch, (ratio * 0.5, 0.5, 0.40, 0.95, 0.0), samples=4
        )

    def run_twin_verdict() -> None:
        asyncio.run(
            assert_loop_stays_responsive(
                lambda: asyncio.sleep(0),
                ratio_budget=0.80,
                samples=4,
                band_top_s=0.170,
                band_ratio_top=0.85 / 1.15,
                abs_ceiling_s=0.400,
            )
        )

    measurement = set_case(0.849)
    run_twin_verdict()
    assert measurement.subject_calls == 4 and measurement.control_calls == 0

    for ratio in (0.85, 0.8505):
        measurement = set_case(ratio)
        with pytest.raises(AssertionError, match="magnitude bound"):
            run_twin_verdict()
        assert measurement.subject_calls == 4 and measurement.control_calls == 0


def test_the_score_fuse_aio_ceiling_headroom_keeps_first_clean_exit(
    monkeypatch,
) -> None:
    """The score_fuse aio twin's pinned parameter combination, with canned
    samples (no wall-clock measurement): ``ratio_budget=0.80`` with
    ``band_ratio_top=0.74``, ``band_top_s=0.170``, ``abs_ceiling_s=0.400``,
    ``samples=4``. The 0.400s ceiling keeps a ratio-clean sample whose gap
    sits in the documented 100-170ms by-design band clean (0.11s gap at
    ratio 0.48 of a 0.23s wall), so the verdict exits on the first sample
    instead of marking it dirty against the shared 100ms default.

    red (the teeth): the same parameter shape still convicts when the gap
    crosses the advisory ratio bound (0.20s of a 0.23s wall reads ratio 0.87,
    past max(0.80, 1.15 x 0.74) = 0.851) after every one of the 4 samples is
    dirty, with the 0.95 CPU share keeping the starvation excuse disarmed."""

    def run_score_twin_verdict() -> None:
        asyncio.run(
            assert_loop_stays_responsive(
                lambda: asyncio.sleep(0),
                ratio_budget=0.80,
                samples=4,
                band_top_s=0.170,
                band_ratio_top=0.74,
                abs_ceiling_s=0.400,
            )
        )

    measurement = _patch_canned_measurement(
        monkeypatch, (0.11, 0.23, 0.20, 0.95, 0.0), samples=4
    )
    run_score_twin_verdict()
    assert measurement.subject_calls == 1 and measurement.control_calls == 0

    measurement = _patch_canned_measurement(
        monkeypatch, (0.20, 0.23, 0.19, 0.95, 0.0), samples=4
    )
    with pytest.raises(AssertionError, match="magnitude bound"):
        run_score_twin_verdict()
    assert measurement.subject_calls == 4 and measurement.control_calls == 0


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

    def small() -> None:
        clock.cpu += 0.001

    def linear_large() -> None:
        clock.cpu += 0.004

    assert_grows_within(
        small,
        linear_large,
        allowed=6.0,
        label="the linear shape",
        claim="the shape regressed",
        samples=2,
    )
    # A shared slowdown inflates both sides proportionally: the per-call
    # readings scale together and the same linear ratio still passes.
    clock.cpu = 0.0
    clock.slowdown = 3.0
    assert_grows_within(
        small,
        linear_large,
        allowed=6.0,
        label="the shared-slowdown linear shape",
        claim="the shape regressed",
        samples=2,
    )
    assert min_thread_cpu_pair_ms(small, linear_large, samples=2) == pytest.approx(
        (3.0, 12.0)
    )
    clock.cpu = 0.0
    clock.slowdown = 1.0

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


def test_linear_growth_gate_convicts_a_quadratic_ratio() -> None:
    """The shared per-doubling gate allows 3x per doubling: a 4x span's 16x
    quadratic ratio raises with the cell label and the factor's own
    allowance."""
    with pytest.raises(AssertionError, match=r"cost grew 1\.00ms -> 16\.00ms") as raised:
        assert_linear_growth(
            1.0, 16.0, 4, 3.0, "the quadratic growth pin"
        )
    assert "allowed 9.0x" in str(raised.value)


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


def test_process_cpu_per_call_measurement_survives_a_coarse_clock(monkeypatch) -> None:
    """Synthetic work advances a 15.625ms tick clock by 1/700 tick per call.

    A single draw reads 0.0 there, so only adaptive batching recovers the
    true per-call CPU cost."""
    tick = 0.015625
    calls_per_tick = 700
    calls = 0

    def work() -> None:
        nonlocal calls
        calls += 1

    def coarse_process_time() -> float:
        return (calls // calls_per_tick) * tick

    monkeypatch.setattr(time, "process_time", coarse_process_time)
    expected_ms = (tick / calls_per_tick) * 1000.0
    cpu_ms = min_process_cpu_per_call_ms(work)
    assert cpu_ms > 0, "the measurement fit inside one CPU clock tick"
    assert cpu_ms == pytest.approx(expected_ms, rel=0.2), (
        f"quantization distorted the per-call CPU cost: {cpu_ms}ms vs {expected_ms}ms"
    )


def test_process_cpu_per_call_measurement_fails_clearly_at_the_batch_cap(
    monkeypatch,
) -> None:
    """A call that burns no measurable process CPU fails at the batch cap
    instead of doubling forever: the clock never advances."""
    monkeypatch.setattr(loop_harness, "MAX_PROCESS_CPU_BATCH", 8)
    monkeypatch.setattr(time, "process_time", lambda: 0.0)
    calls = 0

    def work() -> None:
        nonlocal calls
        calls += 1

    with pytest.raises(AssertionError, match="batch cap"):
        min_process_cpu_per_call_ms(work)
    assert calls == 1 + 1 + 2 + 4 + 8, calls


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


def test_thread_cpu_pair_repeats_the_short_side_to_the_long_side_span(
    monkeypatch,
) -> None:
    """The equal-span thread-CPU contract, pinned on a doubled clock: the
    shorter side's sample block covers the longer side's CPU span and the
    returned small reading is its per-call average, while wall-clock
    descheduling does not move either reading."""
    clock = _FakeClock()
    monkeypatch.setattr(loop_harness, "time", clock)
    small, large, events = _span_ops(
        clock,
        field="cpu",
        first_cost=0.002,
        second_cost=0.008,
        wall_drift=(0.05, 0.01),
    )

    small_ms, large_ms = min_thread_cpu_pair_ms(small, large, samples=1)

    assert (small_ms, large_ms) == pytest.approx((2.0, 8.0))
    _assert_pair_blocks_cover_equal_spans(events)


def test_thread_cpu_pair_repeats_the_second_side_when_it_is_shorter(
    monkeypatch,
) -> None:
    """Equal-span thread-CPU measurement is argument-order independent: the
    faster second operation's block covers the first op's span while both
    returned values remain per-call costs."""
    clock = _FakeClock()
    monkeypatch.setattr(loop_harness, "time", clock)
    small, large, events = _span_ops(
        clock, field="cpu", first_cost=0.008, second_cost=0.002
    )

    small_ms, large_ms = min_thread_cpu_pair_ms(small, large, samples=1)

    assert (small_ms, large_ms) == pytest.approx((8.0, 2.0))
    _assert_pair_blocks_cover_equal_spans(events)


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
    assert "cannot judge a timing ratio" in messages[0]
    assert "4.3x on side 0 (3.0-13.0us)" in messages[0]

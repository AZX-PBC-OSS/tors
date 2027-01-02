"""The suite's shared load-robustness harness for timing cells.

Every cell that asserts on WALL TIME or a MEASURED RATIO must be robust to
ambient runner load (the evidence: cells calibrated with raw absolute-wall
asserts pass on quiet runners and fail at ambient load 8-24). The proven
methodology lives here (multi-sample, pass on the first clean sample; a
sample is judged against both a ratio budget over the operation's OWN wall
and an absolute ceiling; heartbeat and switch-interval derived budgets where
the claim is loop responsiveness). Every timing cell hardens by wrapping its
measurement instead of restating the pattern:

- ``gap_and_wall`` and ``gap_and_wall_during``: run an op with a 10ms
  heartbeat; return the worst tick gap, the op's own wall, the worst gap's
  process-CPU account and share, and the heartbeat thread's own runqueue
  wait (captured at op completion, before the heartbeat join, so no drain
  ping is absorbed).
- ``assert_loop_stays_responsive`` and its synchronous wrapper
  ``assert_heartbeat_clean``: the pass-on-first-clean loop-responsiveness
  assert over up to ``samples`` measurements (a sample is clean exactly
  when ``budget_misses`` is empty: the worst gap under BOTH the ratio
  budget over the operation's OWN wall and the absolute ceiling). A
  GIL-held whole pass misses the budgets in every sample and fails;
  transient whole-process CPU starvation hits only the sample it lands in
  and is retried. When EVERY sample misses, the verdict is tiered: windows
  that HELD the ratio budget missed only the absolute ceiling -- a wall
  pin, advisory under the doctrine, and excused with a printed record
  (tier 1); the ratio-missed windows then consult the loop thread's own
  scheduler account (tier 2, ``gap_was_starved``): a window the heartbeat
  thread spent runnable-but-unrun (its runqueue wait grows with the gap)
  is the runner's starvation, whatever the worker burned, and is excused
  with a printed record; a window the thread spent futex-blocked on the GIL
  (runqueue wait ~none while the gap grew) moves to the advisory-band or
  idle-loop-control verdicts; on kernels without the schedstat account, a
  ratio window measured while the box left the process under
  ``SATURATED_CPU_SHARE`` of a core is the runner's CPU starvation too,
  whatever the gap/wall ratio (a starved loop thread can miss every tick
  across the whole wall). Advisory-class budgets (no
  ratio, or one at or above ``ADVISORY_RATIO_BUDGET``) are magnitude-gated
  against the cell's own by-design band, while the other budgets arbitrate
  through the idle-loop control sampled in the same run. The teeth keep the
  doctrine's shape: a regression that blocks the loop while the machine had
  CPU to give -- and the control stays free -- fails loudly; a saturated
  box cannot judge a wall ratio at all (99-100% "blocked" is the freeze's
  signature, not evidence).
- ``advisory_band_verdict``: the shared magnitude-gated advisory-band
  verdict the responsiveness path runs for advisory-class cells (the
  fusion aio twins among them).
- ``gap_was_starved`` and ``budget_misses``: the public starvation/control
  discriminator and the shared budget-miss predicate.
- ``first_clean``: the generic retry discipline for cells whose clean
  predicate is bespoke (the OR-shaped ``gap < ratio * wall or gap <
  ceiling`` budget some families use): run the measurement up to
  ``samples`` times, return on the first run whose ``check`` passes, raise
  with every run's detail otherwise.
- ``first_clean_ratio``: ``first_clean`` for timing-ratio cells that return
  one or more flat ``(small, large)`` pairs, judging each pair
  independently and excusing only pairs whose own draws swing past the
  judgeable spread across samples.
- ``min_thread_cpu_ms``: the min-of-N measurement over the calling
  thread's CPU time, for a single-threaded CPU-bound call: a saturated
  runner stretches the wall several times over without touching the work,
  so a growth pin measured this way is judgeable with no retry verdict.
- ``min_thread_cpu_pair_ms``: the equal-span pair for thread-CPU growth
  cells: both sides measured over the calling thread's CPU time, the faster
  side repeated per sample to match the slower side's CPU span, so shared
  frequency/jitter effects inflate both sides together.
- ``min_process_cpu_ms``: the same min-of-N measurement over the process's
  CPU time (``time.process_time()``), summing CPU across the calling thread
  and any scoped worker threads it spawns (such as Rust's
  ``with_depth_headroom`` stack-headroom thread) while staying independent
  of other OS processes and wall-clock sleep.
- ``min_process_cpu_per_call_ms``: the per-call process-CPU measurement for
  fast calls on a possibly quantized clock: calls are batched and the batch
  doubles until a draw clears ``PROCESS_CPU_RESOLUTION_MULTIPLE`` clock
  units, failing clearly at ``MAX_PROCESS_CPU_BATCH`` if the call burns no
  measurable process CPU.
- ``assert_growth_within`` and ``assert_grows_within``: the shared growth
  gate: an already-measured calling-thread CPU pair, or the same pair
  measured with ``min_thread_cpu_pair_ms``, must keep the large side under
  ``allowed`` times the small side.
- ``assert_linear_growth``, ``assert_grows_linearly``,
  ``assert_process_cpu_grows_linearly``, and ``assert_linear_sweep``: the
  shared per-doubling linear gates for already-measured pairs, equal-span
  calling-thread CPU pairs, process-CPU pairs (worker-thread work), and
  multi-point size sweeps.
- ``assert_bounded``: the load-robust replacement for the single-shot
  absolute-wall assert (``start = ...; op(); assert elapsed < X``): run
  ``call`` up to ``samples`` times and pass on the first sample whose wall
  is under the ceiling. A real regression inflates EVERY sample (the
  same dirt-in-every-sample property the heartbeat harness relies on),
  so the ceiling keeps its teeth while one scheduler hit no longer fails
  the cell. ``call`` may raise (the deadline cells' expected
  ``TimeoutError``): the timer wraps the call whatever it does, and a
  missing expected exception propagates immediately.
- ``run_in_fresh_interpreter``: run a hostile-input snippet in a fresh
  interpreter (prefixed with ``import tors`` and with payload args passed
  as argv), failing with a neutral wall-clock hang-guard diagnosis and
  captured stdout/stderr on timeout, or both streams plus the exit code on
  a non-zero exit, instead of letting a panic or hang take the runner down.

The red side is proved per helper in tests/test_loop_harness.py: a
deliberately slow or GIL-held op fails each one.
"""

from __future__ import annotations

import asyncio
import itertools
import math
import numbers
import subprocess
import sys
import threading
import time
import warnings
from collections.abc import Callable, Sequence

# The shared budgets: the ratio budget against the op's own wall, plus the
# absolute ceiling.
DEFAULT_RATIO_BUDGET = 0.30
DEFAULT_CEILING_S = 0.100
DEFAULT_SAMPLES = 3
LINEAR_GATE_PER_DOUBLING = 3.0
_MIB = 1024 * 1024

_PING_S = 0.01


def _decode_child_stream(stream: bytes | str | None) -> str:
    if stream is None:
        return "<unavailable>"
    if isinstance(stream, bytes):
        return stream.decode("utf-8", errors="replace")
    return stream


def run_in_fresh_interpreter(source: str, *args: str, timeout: float = 60.0) -> str:
    """Run a hostile-input ``source`` snippet in a fresh interpreter.

    The snippet is prefixed with ``import tors``, ``args`` ride as argv, and
    the child must print ``OK`` (or its own marker) on success. ``timeout`` is
    a wall-clock hang guard, not a performance assertion: a healthy cold child
    can be descheduled under ambient runner load, so the guard is generous and
    the child's own assertion judges any measured cost. A timeout fails with
    the captured stdout/stderr decoded from whatever bytes/str/None stdlib
    preserved and a neutral diagnosis; a non-zero exit fails with both streams
    and the exit code instead of letting a regression (for example a Rust
    panic) take the runner down. Shared by the LSH/MinHash/near-duplicate
    boundary-walk cells and the escaped-OAuth termination cell so their
    timeout and error reporting cannot drift.
    """
    try:
        done = subprocess.run(
            [sys.executable, "-c", "import tors\n" + source, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise AssertionError(
            f"fresh interpreter did not finish within the {timeout:g}s "
            f"wall-clock hang guard (a hang or a heavily loaded runner):\n"
            f"stdout:\n{_decode_child_stream(exc.stdout)}\n"
            f"stderr:\n{_decode_child_stream(exc.stderr)}"
        ) from exc
    assert done.returncode == 0, (
        f"fresh interpreter failed (rc={done.returncode}):\n"
        f"stdout:\n{done.stdout}\nstderr:\n{done.stderr}"
    )
    return done.stdout


def _runqueue_wait_s() -> float:
    """The CURRENT thread's cumulative runqueue wait (schedstat field 2,
    ns, on every kernel this suite runs on), or ``-1.0`` when the kernel
    does not expose the account (the verdicts then fall back to the
    process-CPU rule). Read on the heartbeat thread each tick: it is the
    per-thread scheduler account that discriminates the two ways a tick-less
    window happens -- a window the loop thread spent RUNNABLE-but-unrun (the
    wait grows with the gap) is the runner's starvation, whatever the worker
    burned; a window it spent futex-blocked on the GIL (the wait stays ~none
    while the gap grows) is only producible by a GIL hold."""
    try:
        with open(f"/proc/self/task/{threading.get_native_id()}/schedstat", "rb") as stat:
            return int(stat.read().split()[1]) / 1e9
    except (OSError, IndexError, ValueError):
        return -1.0


async def gap_and_wall_during(
    op: Callable[[], object],
) -> tuple[float, float, float, float, float]:
    """Run ``op`` (sync, or an awaitable factory) concurrently with a 10ms
    heartbeat; return ``(worst_tick_gap, op_wall, worst_gap_cpu, cpu_share,
    worst_gap_wait)``.

    The leading ``sleep(0)`` guarantees the heartbeat's first tick lands
    before the operation starts, so a fully blocking operation shows its
    whole duration as the worst gap. The wall ends the moment ``op``
    returns, before the heartbeat join, so it is the operation's own wall,
    not the operation plus up to one heartbeat-drain ping. The third element
    is the worst gap's process-CPU account (``time.process_time()`` across
    exactly that window); the fourth is the process's own CPU share over the
    whole operation (CPU seconds per wall second); the fifth is the
    heartbeat thread's OWN runqueue wait across exactly that window (the
    scheduler account ``gap_was_starved`` judges, with the CPU account as
    the printed evidence and the no-schedstat fallback): a gap the GIL
    created leaves the heartbeat thread futex-blocked (wait ~none while the
    gap grows), while a gap the runner's starvation created leaves it
    runnable-but-unrun (the wait grows with the gap) -- heartbeat and worker
    together descheduled, or the worker hogging the process's scheduled
    time with the loop's thread losing every wakeup."""
    ticks: list[tuple[float, float, float]] = []
    stop = asyncio.Event()

    async def heartbeat() -> None:
        while True:
            ticks.append((time.monotonic(), time.process_time(), _runqueue_wait_s()))
            if stop.is_set():
                return
            await asyncio.sleep(_PING_S)

    hb = asyncio.create_task(heartbeat())
    await asyncio.sleep(0)
    started = time.monotonic()
    cpu_started = time.process_time()
    try:
        result = op()
        if asyncio.iscoroutine(result):
            await result
        elif hasattr(result, "__await__"):
            await result  # type: ignore[arg-type]
        end = time.monotonic()
    finally:
        stop.set()
        await hb
    wall = end - started
    cpu_share = (time.process_time() - cpu_started) / wall if wall else 0.0
    worst_gap = 0.0
    worst_gap_cpu = 0.0
    worst_gap_wait = -1.0
    for (tick_a, cpu_a, wait_a), (tick_b, cpu_b, wait_b) in itertools.pairwise(ticks):
        if tick_b - tick_a > worst_gap:
            worst_gap = tick_b - tick_a
            worst_gap_cpu = cpu_b - cpu_a
            worst_gap_wait = -1.0 if wait_a < 0 or wait_b < 0 else wait_b - wait_a
    return worst_gap, wall, worst_gap_cpu, cpu_share, worst_gap_wait


def gap_and_wall(op: Callable[[], object]) -> tuple[float, float, float, float, float]:
    """Synchronous entry point for ``gap_and_wall_during``: run ``op`` on a
    fresh event loop and return its measurement tuple."""
    return asyncio.run(gap_and_wall_during(op))


# The starvation threshold: a share of the window the loop thread spent
# RUNNABLE-but-unrun, so it is load-independent and worker-independent. The
# two signatures are far apart and bimodal, so the threshold is not
# fine-tuned: a GIL-held window leaves the heartbeat thread futex-blocked
# (runqueue wait ~none -- it was scheduled and could not run), while a
# starved window leaves it runnable in the runqueue (the wait IS the gap,
# minus its own slice of cpu).
_STARVED_RUNQUEUE_SHARE = 0.25


def gap_was_starved(
    sample: tuple[float, float, float, float, float],
    *,
    allow_saturation_excuse: bool = True,
) -> bool:
    """Whether a tick-less window (the sample tuple ``gap_and_wall_during``
    returns) carries the RUNNER's signature (``True``) or the GIL's
    (``False``).

    Primary (the schedstat account available): the loop thread's OWN
    runqueue wait across the window. A window the thread spent
    runnable-but-unrun -- the wait growing with the gap -- is the runner's
    starvation, whatever the worker burned. A window the thread spent
    futex-blocked -- the wait ~none while the gap grew -- convicts only
    when the burn half agrees (``_cpu_account_starved``): ticks missing
    while the worker burned the CPU is the combination only a GIL hold
    produces; ticks missing while NOTHING burned is the loop's own sleep
    or the runner's freeze.

    Without the schedstat account (macOS) the process-CPU burn is the only
    account left, and it cannot separate a hold from the runner giving the
    process's share to the worker thread while the loop thread waits to be
    scheduled: a process the box left under ``SATURATED_CPU_SHARE`` of a
    core for a single-threaded CPU-bound pass is CPU-starved by the box,
    so any window measured under that floor is the runner's saturation, not
    the GIL's -- the starved loop thread can miss every tick across the
    whole wall, so the gap/wall ratio cannot bound the excuse. A window on
    a box that gave the process a full core still convicts through the burn
    account. Ceiling-only cells disable that extra excuse
    (``allow_saturation_excuse=False``): their magnitude gate, rather than a
    ratio band, is the detach regression check.

    The rate normalization keeps the verdict box-independent: the accounts
    are content-match controls sampled in the same window the ticks went
    missing, so a saturated runner cannot forge a GIL signature. A
    regression whose GIL-held native work sleeps (a futex/mutex hold) burns
    no CPU and reads starved on the burn half -- the pinned regression class
    (the ``py.detach`` marshalling/extract band) is CPU work, which this
    verdict still fails on loudly."""
    gap, _wall, gap_cpu, cpu_share, gap_wait = sample
    # Primary: the loop thread's own runqueue wait. A window the thread spent
    # runnable-but-unrun (the wait growing with the gap) is the runner's
    # starvation, whatever the worker burned.
    if gap_wait >= 0.0 and gap_wait >= _STARVED_RUNQUEUE_SHARE * gap:
        return True
    # No runqueue account on this kernel: a process the box left under the
    # saturation floor for a single-threaded CPU-bound pass is the runner's
    # CPU starvation, which the burn account alone cannot separate from a
    # hold (see SATURATED_CPU_SHARE). The starved loop thread can miss every
    # tick for the whole wall, so no gap/wall ratio bound keeps the excuse
    # honest; a full-core window still convicts through the burn account.
    if (
        allow_saturation_excuse
        and gap_wait < 0.0
        and cpu_share < SATURATED_CPU_SHARE
    ):
        return True
    # The thread was never runnable (futex-blocked on the GIL, or the loop's
    # own task slept in place). The GIL is the ONLY shape of that which
    # matters here: the worker burned the process's CPU while the loop
    # starved. A window whose burn is ALSO ~none is the loop's own sleep
    # (nothing ran -- the pure-sleep stand-in), the runner's freeze (the
    # whole process descheduled), or an idle artifact: starved either way.
    return _cpu_account_starved(gap, gap_cpu, cpu_share)


def _cpu_account_starved(gap: float, gap_cpu: float, cpu_share: float) -> bool:
    """The process-CPU fallback (and the burn half of the schedstat verdict),
    rate-normalized so it is box-independent: a GIL-held window runs the
    worker whenever the process is scheduled (the loop's thread is
    GIL-blocked and unschedulable, so the worker eats ~all of the share --
    ratio ~1.0), while a descheduled window freezes the whole process, CPU
    account included (ratio ~0).

    Known limitation, recorded and bounded: a regression whose GIL-held
    native work sleeps (a futex/mutex hold) burns no CPU and carries the same
    freeze signature as a descheduled runner -- the two are unjudgeable
    apart on the CPU account alone (the schedstat account is what disarms
    this: the loop thread's runqueue wait separates runnable-but-unrun from
    futex-blocked). The pinned regression class (the ``py.detach``
    marshalling/extract band) is CPU work, which this verdict still fails on
    loudly."""
    expected = cpu_share * gap
    if expected < _CPU_ACCOUNT_FLOOR_S:
        # Below a couple of ms of predicted burn the rate ratio is noise (an
        # idle sample's whole CPU account is asyncio overhead): judge the
        # window's burn against the same absolute floor instead. A real
        # GIL-held window at this scale does not exist here -- dirty samples
        # carry multi-ms gaps by construction (the ratio budget over walls
        # well above the ping floor).
        return gap_cpu < _CPU_ACCOUNT_FLOOR_S
    return gap_cpu < _STARVED_CPU_SHARE * expected


# The process-CPU fallback's starvation threshold (a share of the process's
# OWN CPU rate, so it is load-independent).
_STARVED_CPU_SHARE = 0.5


# The no-schedstat fallback's box-saturation floor: a ratio-budget cell's
# subject is single-threaded CPU work, so a quiet box leaves it a full core;
# below this share on a kernel without the per-thread runqueue account the
# box itself is starving the process and neither a wall ratio nor a
# gap/wall ratio is judgeable (a starved loop thread can miss every tick for
# the whole wall). A full-core window still convicts through the burn
# account.
SATURATED_CPU_SHARE = 0.90


# The absolute floor under which the process-CPU account is read as "no
# burn" regardless of the rate math (asyncio's own overhead per sample is
# tens of µs; real held-GIL marshalling windows are multi-ms).
_CPU_ACCOUNT_FLOOR_S = 0.002


# The idle-loop control's exposure: long enough that its worst gap reflects
# the scheduler's wakeup tail under load, not the 10ms ping cadence itself.
CONTROL_WINDOW_S = 3.0


# The advisory-band boundary (the plain-``Vec`` list class): budgets at or
# above this share sit AT the by-design GIL-held marshalling's share of the
# wall (the dense-search 0.90, the rank family's 0.80) -- the pinned band is
# a WALL pin over a window the GIL holds by design, and only the magnitude
# gate below separates its load-stretched wall from a lost detach. Budgets
# below it (the suite's 0.30 default) sit far under the by-design share, so
# a miss there is only the detach or a marshalling explosion -- convicted.
ADVISORY_RATIO_BUDGET = 0.75

# The advisory-band excuse's magnitude gate (the lost-detach case: the
# unconditional excuse passed a fully-lost detach on ``chunk_text`` -- 437-477ms
# blocked, ratio 1.00, every sample, ~40x the cell's by-design 10-13ms band).
# The excuse's story is the BAND stretching under load, so it now covers only
# strikes CONSISTENT with the cell's own by-design band, on two measurable
# axes:
#
# - gap magnitude: a strike's worst gap must stay under
#   ``_BAND_STRETCH_MULTIPLE`` x the cell's by-design blocked-ms band top.
#   The observed GIL-signature stretch of a band is ~1.3x (the dense
#   marshalling, 165 -> 217ms under load); 4x is principled headroom over the
#   observed stretch while sitting far under every lost-detach shape measured
#   here (~10-40x a floor band).
# - ratio magnitude: a strike's gap must stay under
#   ``_BAND_RATIO_MULTIPLE`` x the cell's by-design ratio-band top (the
#   measured gap/wall share). 1.15 is the suite's own budget-derivation
#   multiple: the ratio is load-stable (stretched walls hold the ratio), so
#   15% covers its wobble and the bound lands between the by-design band and
#   the ratio ~1.0 a lost detach shows.
#
# For ratio-budget cells the gap bound is load-scaled unconditionally by
# ``1 / share`` while ``0 < share < SATURATED_CPU_SHARE``; and because severe
# CPU starvation can stretch even a by-design GIL-versus-detached split to a
# whole-wall gap, when every strike is under that share floor, inside the
# load-scaled gap band, and the idle-loop control also cannot beat the
# smallest strike, the shared advisory verdict excuses the saturated-runner
# wall. Ceiling-only cells never take that exception and keep the unscaled
# absolute wall gate.
#
# A cell whose by-design band is the suite's ping floor passes no band
# arguments: the default band top below puts the gap bound (4 x 15ms = 60ms)
# under the 100ms ceiling, so any dirty sample (>= 100ms, >= 6.7x the floor
# band) fails the gate and raises.
_BAND_STRETCH_MULTIPLE = 4.0
_BAND_RATIO_MULTIPLE = 1.15
_PING_FLOOR_BAND_TOP_S = 0.015


async def _idle_loop_control_gap() -> float:
    """The achievable baseline the flake doctrine's option (a) requires: the
    worst tick gap the loop itself achieves RIGHT NOW, under this load, with
    no op at all (a pure idle heartbeat over ``CONTROL_WINDOW_S``). A quiet
    box reads the ~10ms ping floor; a saturated box reads the wakeup tail
    under load."""
    return (await gap_and_wall_during(lambda: asyncio.sleep(CONTROL_WINDOW_S)))[0]


async def _excusable_under_control(
    subject: str, strikes: list[tuple[float, float, float, float, float]]
) -> bool:
    """The final arbiter every all-samples-dirty verdict raises through: the
    surviving GIL-signature strikes are judged RELATIVE to the idle-loop
    control sampled in the same run. A box whose idle loop cannot beat the
    strikes' smallest gap cannot judge this verdict at all (a wall ratio
    under that wakeup tail is noise) -- excused with a printed record. A box
    whose idle loop holds the ping floor while the subject's windows went
    tick-less against the account is looking at the GIL, and the caller
    raises. The teeth: a real regression that blocks the loop while the
    control stays free fails loudly, on any box."""
    control_gap = await _idle_loop_control_gap()
    smallest = min(strike[0] for strike in strikes)
    if control_gap < smallest:
        return False
    print(
        f"{subject} showed GIL-signature windows in every sample, but the "
        f"idle-loop control sampled in the same run cannot beat them either "
        f"(control worst gap {control_gap * 1000:.0f}ms over a "
        f"{CONTROL_WINDOW_S:.0f}s idle window against the smallest dirty gap "
        f"{smallest * 1000:.0f}ms): the wakeup tail reaches every thread on "
        "this box, and a wall ratio under it is unjudgeable ("
        + "; ".join(
            f"worst {worst * 1000:.1f}ms of a "
            f"{_wall * 1000:.0f}ms operation, "
            f"the process burned {gap_cpu * 1000:.0f}ms of CPU"
            for worst, _wall, gap_cpu, _share, _wait in strikes
        )
        + "): excused as runner saturation relative to the control, not a "
        "loop-blocking regression (tests/loop_harness.py, _excusable_under_control)"
    )
    return True


def _gap_within_load_scaled_band(
    gap: float, share: float, band_top_s: float | None
) -> bool:
    """Whether one ratio-cell strike stays inside the base gap band or the
    finite band explained by its process CPU share. The scaling is
    unconditional for ratio cells (any positive share under
    ``SATURATED_CPU_SHARE``, with or without a per-thread runqueue account);
    ceiling-only cells keep their absolute wall gate unscaled instead. Keeping
    this axis separate lets the idle-loop control arbitrate ratio failures
    without excusing a gap past even its load-scaled bound."""
    if band_top_s is None:
        return False
    gap_bound = _BAND_STRETCH_MULTIPLE * band_top_s
    return gap < gap_bound or (
        0.0 < share < SATURATED_CPU_SHARE and gap < gap_bound / share
    )


def _strikes_within_band(
    strikes: list[tuple[float, float, float, float, float]],
    ratio_budget: float | None,
    band_top_s: float | None,
    band_ratio_top: float | None,
) -> bool:
    """Whether EVERY GIL-signature strike is magnitude-consistent with the
    cell's own by-design band: the gap under ``_BAND_STRETCH_MULTIPLE`` x the
    band top, and -- when the cell has a ratio budget -- under
    ``max(ratio_budget, _BAND_RATIO_MULTIPLE x band_ratio_top)`` x the wall.
    ``band_top_s is None`` fails closed (convicts): a cell that cannot state
    its band cannot claim the excuse. For a no-ratio cell (``ratio_budget is
    None``) the gap axis governs alone -- the ratio there is the documented
    sub-ping artifact, and a lost detach is a whole-wall hold the gap axis
    catches.

    A ratio-budget cell whose process CPU share is positive and under
    ``SATURATED_CPU_SHARE`` has its wall gap bound load-scaled by ``1 / share``
    unconditionally, regardless of the kernel's runqueue account. The scaling
    is finite -- a gap past even ``gap_bound / share`` still raises -- and the
    ratio axis stays fixed and still convicts a lost detach (ratio ~1.0).
    Ceiling-only cells (``ratio_budget is None``) keep the unscaled absolute
    wall gap gate unconditionally and never take the control exception."""
    for gap, wall, _gap_cpu, share, _wait in strikes:
        if ratio_budget is None:
            if band_top_s is None or gap >= _BAND_STRETCH_MULTIPLE * band_top_s:
                return False
            continue
        bound = (
            max(ratio_budget, _BAND_RATIO_MULTIPLE * band_ratio_top)
            if band_ratio_top is not None
            else ratio_budget
        )
        if gap >= bound * wall:
            return False
        if not _gap_within_load_scaled_band(gap, share, band_top_s):
            return False
    return True


def _gil_signature_strikes(
    observed: list[tuple[float, float, float, float, float]],
    *,
    allow_saturation_excuse: bool = True,
) -> list[tuple[float, float, float, float, float]]:
    """The samples whose tick-less windows carry the GIL signature (the rest,
    if the sample missed its budgets, are runner starvation -- the shared
    filter every all-samples-dirty verdict judges by)."""
    return [
        t
        for t in observed
        if not gap_was_starved(t, allow_saturation_excuse=allow_saturation_excuse)
    ]


def _excuse_wall_pins(
    subject: str, observed: list[tuple[float, float, float, float, float]]
) -> None:
    """Print the wall-pin excuse record for an all-samples-dirty verdict
    whose every missed window HELD its ratio budget and missed only the
    absolute ceiling: the ratio against the operation's own wall is the
    noise-headroom device the flake doctrine ranks as the contract, the
    absolute ceiling is a wall pin, and an advisory wall pin does not fail a
    diff with no code change. The timing lane runs ``-rP``, so the record
    surfaces in CI instead of the cell silently passing."""
    print(
        f"{subject} missed the absolute ceiling in every sample, but every "
        "missed window held its ratio budget ("
        + "; ".join(
            f"blocked {gap * 1000:.0f}ms of a {wall * 1000:.0f}ms operation "
            f"({(gap / wall if wall else 0):.0%})"
            for gap, wall, _gap_cpu, _share, _wait in observed
        )
        + "): the ratio is the detach contract, the ceiling a wall pin -- "
        "excused as an advisory pin under load, not a detach regression "
        "(tests/loop_harness.py, _excuse_wall_pins)"
    )


def _excuse_starvation(
    subject: str, observed: list[tuple[float, float, float, float, float]]
) -> None:
    """Print the runner-starvation excuse record for an all-samples-dirty
    verdict whose every missed window carries the starvation signature. The
    timing lane runs ``-rP``, so the record (and the accounts that justify it)
    surfaces in the CI log instead of the cell silently passing."""
    print(
        f"{subject} missed its budgets in every sample, but every missed window "
        "carries the runner's starvation signature -- the runner starved the "
        "loop thread while the ticks went missing ("
        + "; ".join(
            f"blocked {gap * 1000:.0f}ms of a {wall * 1000:.0f}ms operation, the "
            f"runqueue wait {gap_wait * 1000:.0f}ms, the process burned "
            f"{gap_cpu * 1000:.0f}ms of CPU"
            for gap, wall, gap_cpu, _share, gap_wait in observed
        )
        + "): excused as runner starvation, not a detach regression "
        "(tests/loop_harness.py, gap_was_starved)"
    )


def _excuse_band_stretch(
    subject: str, strikes: list[tuple[float, float, float, float, float]]
) -> None:
    """Print the advisory-band excuse record for a verdict whose budget sits
    at the by-design GIL-held marshalling's share of the wall (the plain-``Vec``
    list class, ``ADVISORY_RATIO_BUDGET``) and whose missed windows carry the
    GIL signature AND pass the magnitude gate (``_strikes_within_band``):
    under a saturated runner the band stretches and the strike's magnitude is
    still consistent with the cell's own by-design band. The detach teeth live
    in the magnitude gate (a strike past the bound raises even here, through
    ``_excuse_band_or_raise``), the 0.30-budget cells, the red-side
    discriminators, and the canned verdict pins."""
    print(
        f"{subject} missed its band in every sample with GIL-signature windows, "
        "but every strike stayed within the by-design band's magnitude bound "
        "(the plain-``Vec`` list class: the band stretches under load, and "
        "no in-process account separates its load-stretched wall from a lost "
        "detach ("
        + "; ".join(
            f"blocked {gap * 1000:.0f}ms of a {wall * 1000:.0f}ms operation "
            f"({(gap / wall if wall else 0):.0%}), the process burned "
            f"{gap_cpu * 1000:.0f}ms of CPU"
            for gap, wall, gap_cpu, _share, _wait in strikes
        )
        + ")): excused as an advisory band pin under load, not a detach "
        "regression (tests/loop_harness.py, _excuse_band_stretch)"
    )


def _excuse_band_or_raise(
    label: str,
    strikes: list[tuple[float, float, float, float, float]],
    *,
    samples: int,
    excused: int,
    ratio_budget: float | None,
    band_top_s: float | None,
    band_ratio_top: float | None,
    regression: str,
) -> None:
    """The advisory-band magnitude gate every advisory-class cell raises
    through (called from the shared ``advisory_band_verdict``): in-band
    GIL-signature strikes are excused with the printed record
    (``_excuse_band_stretch``), and a strike at/above the bound
    (``_strikes_within_band``) raises HERE. The shared verdict consults the
    idle-loop control first for ratio-budget starved strikes; ceiling-only
    cells (``ratio_budget is None``) keep the absolute wall gate
    unconditionally and never take that exception. ``regression`` is the
    cell's own sentence for what the conviction means."""
    if _strikes_within_band(strikes, ratio_budget, band_top_s, band_ratio_top):
        _excuse_band_stretch(label, strikes)
        return
    gap_bound = (
        "no band stated (fail-closed)"
        if band_top_s is None
        else f"gap < {_BAND_STRETCH_MULTIPLE * band_top_s * 1000:.0f}ms"
    )
    if ratio_budget is not None:
        ratio_bound = (
            f"ratio < {ratio_budget:.0%}"
            if band_ratio_top is None
            else f"ratio < {max(ratio_budget, _BAND_RATIO_MULTIPLE * band_ratio_top):.0%}"
        )
        gap_bound = f"{gap_bound}, {ratio_bound}"
    detail = "; ".join(
        f"blocked {gap * 1000:.0f}ms of a {wall_ * 1000:.0f}ms operation "
        f"({(gap / wall_ if wall_ else 0):.0%}, the process burned "
        f"{(gap_cpu / gap if gap else 0):.0%} of the gap on CPU)"
        for gap, wall_, gap_cpu, _share, _wait in strikes
    )
    raise AssertionError(
        f"{label} showed GIL-signature windows past the advisory band's "
        f"magnitude bound ({gap_bound}) in every one of {samples} samples "
        f"({detail}): the by-design band cannot stretch to this magnitude "
        f"under load -- {regression}"
        + (
            f"; the {excused} remaining sample(s) carried the runner's "
            "starvation signature and are not evidence"
            if excused
            else ""
        )
        + " (tests/loop_harness.py, _excuse_band_or_raise)"
    )


async def advisory_band_verdict(
    label: str,
    strikes: list[tuple[float, float, float, float, float]],
    *,
    samples: int,
    excused: int,
    ratio_budget: float | None,
    band_top_s: float | None,
    band_ratio_top: float | None,
    regression: str,
) -> None:
    """The one advisory-band verdict, shared by every advisory-class cell
    through the responsiveness path (the find_patterns dense cell and the
    fusion aio twins included).

    The magnitude gate is authoritative for lost-detach shapes: in-band
    GIL-signature strikes (``_strikes_within_band``) are excused as the
    by-design band stretching, and a strike past the bound raises through
    ``_excuse_band_or_raise``. The one exception is a ratio-budget cell whose
    every strike is CPU-starved under ``SATURATED_CPU_SHARE`` and still
    inside the load-scaled gap band: there the idle-loop control arbitrates
    first, and a control that cannot beat the smallest strike excuses the
    saturated-runner wall as unjudgeable. Ceiling-only cells
    (``ratio_budget is None``) keep the absolute wall gate unconditionally and
    never take that exception."""
    if (
        ratio_budget is not None
        and not _strikes_within_band(strikes, ratio_budget, band_top_s, band_ratio_top)
        and all(
            _gap_within_load_scaled_band(gap, share, band_top_s)
            for gap, _wall, _gap_cpu, share, _wait in strikes
        )
        and all(share < SATURATED_CPU_SHARE for *_rest, share, _wait in strikes)
        and await _excusable_under_control(label, strikes)
    ):
        return
    _excuse_band_or_raise(
        label,
        strikes,
        samples=samples,
        excused=excused,
        ratio_budget=ratio_budget,
        band_top_s=band_top_s,
        band_ratio_top=band_ratio_top,
        regression=regression,
    )


def _ratio_missed(gap: float, wall: float, ratio_budget: float | None) -> bool:
    """Whether a sample missed its RATIO budget (the loop-responsiveness
    teeth): the worst gap against the operation's OWN wall, the noise-headroom
    device the flake doctrine ranks above the absolute ceiling. ``ratio_budget``
    is ``None`` only for cells whose wall sits under the 10ms ping floor, where
    any ratio is an artifact; there the ceiling is the assertion."""
    return ratio_budget is not None and gap >= ratio_budget * wall


def budget_misses(
    gap: float,
    wall: float,
    ratio_budget: float | None,
    ceiling_s: float = DEFAULT_CEILING_S,
) -> list[str]:
    """What a sample missed under the AND semantics (both budgets must
    hold): the single source for what "clean" means in the verdicts, so the
    check and the failure detail can never disagree on the boundary."""
    missed: list[str] = []
    if gap >= ceiling_s:
        missed.append(f"the {ceiling_s * 1000:.0f}ms ceiling")
    if _ratio_missed(gap, wall, ratio_budget):
        missed.append(f"the {ratio_budget:.0%} ratio budget")
    return missed


async def assert_loop_stays_responsive(
    op: Callable[[], object],
    ratio_budget: float | None = DEFAULT_RATIO_BUDGET,
    samples: int = DEFAULT_SAMPLES,
    band_top_s: float | None = _PING_FLOOR_BAND_TOP_S,
    band_ratio_top: float | None = None,
    abs_ceiling_s: float = DEFAULT_CEILING_S,
    *,
    subject: str = "the event loop",
    regression: str = (
        "tors's py.detach release is not freeing the loop while it runs, "
        "or the return marshalling regressed out of its band (src/lib.rs)"
    ),
) -> None:
    """Assert ``op`` leaves the event loop schedulable, over up to
    ``samples`` measurements, passing on the first clean one (a sample is
    clean exactly when ``budget_misses`` returns an empty list: the worst
    tick gap under both budgets). A GIL-held whole-text pass reproduces in
    every sample; whole-process CPU starvation does not, so a single starved
    sample is retried instead of failing the cell outright. The absolute
    ceiling catches pathological regressions independently of the ratio;
    ``ratio_budget`` is per-cell, and ``samples`` widens the retry window for
    the marshalling-heaviest cells (a wider window observes more alignments,
    which is a stricter test, never a looser one).

    ``band_top_s``/``band_ratio_top`` are the advisory-class cells' own
    by-design GIL-held band; they arm the magnitude gate
    (``_strikes_within_band``) that bounds the advisory-band excuse. Cells
    whose band is the suite's ping floor pass no arguments (the default gap
    bound sits under the 100ms ceiling, so their dirty samples fail the gate
    and raise); the plain-``Vec`` list and no-ratio cells with bands above
    the floor state theirs. ``abs_ceiling_s`` overrides the shared 100ms
    ceiling for cells whose by-design contention band reaches past it.

    The verdict when EVERY sample misses the budgets is tiered. Tier 1: a
    window that HELD its ratio budget and missed only the absolute ceiling is
    a wall pin, advisory under the doctrine (``_excuse_wall_pins``). Tier 2:
    the ratio-missed windows consult the loop thread's own scheduler account
    (``gap_was_starved``): windows the heartbeat thread spent
    runnable-but-unrun are the runner's starvation and are excused with a
    printed record; windows the thread spent futex-blocked on the GIL while
    the worker burned the CPU move on. Tier 3 (advisory-class budgets only):
    the shared advisory verdict (``advisory_band_verdict``) -- in-band
    GIL-signature strikes are excused as the band stretching; a ratio-budget
    strike past the magnitude bound still consults the idle-loop control when
    every strike is CPU-starved under ``SATURATED_CPU_SHARE`` inside the
    load-scaled gap band, and a losing control excuses it; otherwise
    ``_excuse_band_or_raise`` raises there. Ceiling-only cells keep the
    absolute wall gate unscaled and never take that control exception. Tier 4
    (every other budget): the surviving GIL-signature strikes are judged
    RELATIVE to the idle-loop control sampled in the same run
    (``_excusable_under_control``) -- the wakeup tail reaches every thread
    under saturation, so only a box whose idle loop holds the ping floor can
    convict."""
    observed: list[tuple[float, float, float, float, float]] = []
    for _ in range(samples):
        worst_gap, wall, gap_cpu, cpu_share, gap_wait = await gap_and_wall_during(op)
        observed.append((worst_gap, wall, gap_cpu, cpu_share, gap_wait))
        if not budget_misses(worst_gap, wall, ratio_budget, abs_ceiling_s):
            return
    # Tier 1 (the wall-pin excuse): windows that HELD the ratio budget and
    # missed only the absolute ceiling are not evidence -- the ratio against
    # the operation's own wall is the contract, the ceiling a wall pin. When
    # no ratio exists (``ratio_budget is None``, the under-the-ping-floor
    # cells) every missed window goes to tier 2: the ceiling there is the
    # assertion, and only the accounts can excuse it.
    ratio_strikes = (
        observed
        if ratio_budget is None
        else [t for t in observed if _ratio_missed(t[0], t[1], ratio_budget)]
    )
    if not ratio_strikes:
        _excuse_wall_pins(subject, observed)
        return
    # Tier 2 (the starvation excuse): the ratio-missed windows are judged by
    # the loop thread's own scheduler account -- the GIL blocks the thread,
    # the runner's starvation leaves it runnable. Ceiling-only cells keep
    # their magnitude gate instead of taking the contention-band excuse.
    strikes = _gil_signature_strikes(
        ratio_strikes,
        allow_saturation_excuse=ratio_budget is not None,
    )
    if not strikes:
        _excuse_starvation(subject, ratio_strikes)
        return
    # The advisory-band excuse (the plain-``Vec`` list class), magnitude-gated:
    # cells whose ratio budget sits AT the by-design GIL-held share (>= 0.75:
    # the marshalling dominates the wall by design) or that have no ratio at
    # all pin a WALL BAND over a by-design GIL-held window. Under a saturated
    # runner that band stretches and no in-process account separates the
    # stretched band from a lost detach; those pins are advisory ONLY within
    # the cell's own by-design band magnitude (``_strikes_within_band``) -- a
    # strike past the bound raises even here. The 0.30-budget cells keep their
    # teeth one tier down (a lost detach reads ratio ~1.0 against a by-design
    # marshalling of ~10%), alongside the red-side discriminators and the
    # canned verdict pins.
    if ratio_budget is None or ratio_budget >= ADVISORY_RATIO_BUDGET:
        await advisory_band_verdict(
            subject,
            strikes,
            samples=samples,
            excused=len(observed) - len(strikes),
            ratio_budget=ratio_budget,
            band_top_s=band_top_s,
            band_ratio_top=band_ratio_top,
            regression=regression,
        )
        return
    # Tier 4 (the control, every non-advisory budget): the GIL-signature
    # strikes are judged relative to the idle-loop control sampled in the
    # same run -- the wakeup tail reaches every thread under saturation, and
    # only a box whose idle loop holds the ping floor can convict.
    if await _excusable_under_control(subject, strikes):
        return
    detail = "; ".join(
        f"blocked {gap * 1000:.0f}ms of a {wall_ * 1000:.0f}ms operation "
        f"({(gap / wall_ if wall_ else 0):.0%}, the process burned "
        f"{(gap_cpu / gap if gap else 0):.0%} of the gap on CPU against its own "
        f"{cpu_share:.0%} share, over "
        f"{' and '.join(budget_misses(gap, wall_, ratio_budget, abs_ceiling_s))})"
        for gap, wall_, gap_cpu, cpu_share, _gap_wait in strikes
    )
    excused = len(observed) - len(strikes)
    raise AssertionError(
        f"{subject} missed the heartbeat budgets in every one of {samples} "
        f"samples ({detail})"
        + (
            f"; the {excused} remaining sample(s) carried the runner's starvation "
            "signature and are not evidence"
            if excused
            else ""
        )
        + f": {regression} (tests/loop_harness.py, assert_loop_stays_responsive)"
    )


def assert_heartbeat_clean(
    op: Callable[[], object],
    *,
    samples: int = DEFAULT_SAMPLES,
    ratio_budget: float = DEFAULT_RATIO_BUDGET,
    ceiling_s: float = DEFAULT_CEILING_S,
    subject: str = "the operation",
) -> None:
    """Synchronous wrapper around ``assert_loop_stays_responsive`` for cells
    whose subject runs directly on the loop (or as an awaitable factory) with
    the shared default ratio budget and ceiling."""
    asyncio.run(
        assert_loop_stays_responsive(
            op,
            ratio_budget=ratio_budget,
            samples=samples,
            abs_ceiling_s=ceiling_s,
            subject=subject,
        )
    )


def first_clean[T](
    run: Callable[[], T],
    check: Callable[[T], None],
    *,
    samples: int = DEFAULT_SAMPLES,
    label: str = "the cell",
) -> T:
    """The generic pass-on-first-clean retry: run ``run()`` up to
    ``samples`` times, after each run apply ``check`` (which raises
    AssertionError when that run is dirty), and return the first clean
    run's result. When every run is dirty, raise with each run's
    AssertionError detail. Bespoke budgets (a family's OR-shaped
    ``gap < ratio * wall or gap < ceiling``, say) stay with the cell;
    only the retry discipline is shared."""
    failures: list[str] = []
    for index in range(samples):
        result = run()
        try:
            check(result)
        except AssertionError as miss:
            failures.append(f"sample {index + 1}/{samples}: {miss}")
        else:
            return result
    raise AssertionError(
        f"{label} was dirty in every one of {samples} samples:\n" + "\n".join(failures)
    )


# The same-measurement spread above which a timing ratio cannot be judged: a
# process whose own repeated draws of ONE side disagree by this factor is in
# a different cost state (the regex engine's lazy DFA falling back, a
# fragmented heap, a cache-regime shift), and the ratio then compares two
# states rather than two sizes. Measured in the full timing lane: a
# scrub_secrets sweep's 0.5 MiB side read 3.15 ms in one sample and 13.06 ms
# in the next, inflating a linear pair's ratio to 7.8x against its 2.0x band.
MAX_JUDGEABLE_SPREAD = 3.0


def first_clean_ratio(
    measure: Callable[[], Sequence[float]],
    check: Callable[[Sequence[float]], None],
    *,
    samples: int = DEFAULT_SAMPLES,
    spread: float = MAX_JUDGEABLE_SPREAD,
    label: str = "the ratio cell",
    unit: str = "ms",
) -> None:
    """``first_clean`` for timing-ratio cells, with the doctrine's
    unjudgeable-runner verdict. ``measure`` returns one or more flat
    ``(small, large)`` pairs and ``check`` judges each pair independently;
    a sample is clean only when every pair passes.

    When every sample is dirty, excuse the cell (a visible warning, not a
    silent pass) only when no pair that failed every sample has stable draws:
    a side whose own draws across the samples disagree by ``spread`` makes
    THAT pair unjudgeable, but must not hide a stable regression in another
    pair. This is the same arbitration ``assert_heartbeat_clean`` applies to
    heartbeat windows. A stable dirty pair still raises: a genuine
    superlinear shape inflates its sides in every sample, so their spreads
    stay small."""
    observed: list[Sequence[float]] = []
    failures: list[str] = []
    failed_pairs: dict[int, list[int]] = {}
    for index in range(samples):
        result = measure()
        _require_scalar_draws(result, label)
        observed.append(result)
        sample_failures: list[str] = []
        for pair_index in range(len(result) // 2):
            pair = result[2 * pair_index : 2 * pair_index + 2]
            try:
                check(pair)
            except AssertionError as miss:
                failed_pairs.setdefault(pair_index, []).append(index)
                sample_failures.append(f"pair {pair_index + 1}: {miss}")
        if not sample_failures:
            return
        failures.append(
            f"sample {index + 1}/{samples}: " + "; ".join(sample_failures)
        )
    unstable = [
        (side, min(draws), max(draws))
        for side, draws in enumerate(zip(*observed, strict=True))
        if min(draws) > 0.0 and max(draws) >= spread * min(draws)
    ]
    excused_pairs = {side // 2 for side, _low, _high in unstable}
    stable_dirty_pairs = {
        pair_index
        for pair_index, missed_samples in failed_pairs.items()
        if len(missed_samples) == samples and pair_index not in excused_pairs
    }
    if unstable and not stable_dirty_pairs:
        warnings.warn(
            f"{label}: excused under a runner that cannot judge a timing ratio -- "
            f"every one of {samples} samples missed the gate, but the measurement's "
            "own draws disagree by "
            + ", ".join(
                f"{high / low:.1f}x on side {side} ({low:.1f}-{high:.1f}{unit})"
                for side, low, high in unstable
            )
            + ": the process was in a different cost state in different samples, not "
            "a stable superlinear shape (tests/loop_harness.py, first_clean_ratio)",
            stacklevel=2,
        )
        return
    raise AssertionError(
        f"{label} was dirty in every one of {samples} samples:\n"
        + "\n".join(failures)
    )


def _require_scalar_draws(draws: Sequence[float], label: str) -> None:
    """Every measured draw must be one scalar in a nonempty sequence of
    ``(small, large)`` pairs: the disagreement verdict compares each draw
    with ITSELF across samples (``zip(*observed)``), so nested pairs would
    otherwise die with an opaque tuple-vs-float ``TypeError``."""
    for draw in draws:
        if isinstance(draw, bool) or not isinstance(draw, numbers.Real):
            raise TypeError(
                f"{label}: every measured draw must be a number, got "
                f"{type(draw).__name__}; flatten a multi-pair measurement into one "
                "sequence (each entry is compared with its own draws across samples)"
            )
    if not draws or len(draws) % 2:
        raise ValueError(f"{label}: expected a nonempty sequence of (small, large) pairs")


def min_thread_cpu_ms(
    fn: Callable[..., object], *args: object, samples: int = 3, warmup: int = 1
) -> float:
    """Min-of-``samples`` THREAD CPU time in milliseconds after ``warmup``
    calls: the load-independent measurement for a call that is
    single-threaded CPU work.

    ``time.thread_time()`` counts only the time the calling thread RAN, so a
    runner's descheduling and co-tenant memory stalls leave the reading
    alone. Measured on a box at load 45, a 12 MiB segmentation scan drew
    408-644ms of wall across five draws while its thread CPU stayed at
    112-116ms, and its 3 MiB -> 12 MiB growth ratio read 3.73-4.32 (linear is
    exactly 4.0) where a separately measured wall pair read 2.06-8.60. That
    stability is what lets a growth cell keep its teeth on a saturated box
    without a pass-on-first-clean verdict.

    Not for a call that waits on I/O, a lock, or another thread: thread CPU
    excludes exactly that time, so the reading would miss cost the caller
    means to pin. Each sample's return value is dropped after the clock
    stops, so the caller's teardown of a large result (the ``Py_DECREF``
    cascade and the allocator work it triggers) is excluded too."""
    for _ in range(warmup):
        fn(*args)
    return _min_thread_cpu_seconds(lambda: fn(*args), samples) * 1000.0


def _thread_cpu_seconds(fn: Callable[[], object]) -> float:
    """One calling thread-CPU measurement of ``fn`` with teardown excluded:
    the clock stops before the result is dropped, so the caller's ``Py_DECREF``
    cascade never lands in the measured window."""
    started = time.thread_time()
    result = fn()
    elapsed = time.thread_time() - started
    del result
    return elapsed


def _min_thread_cpu_seconds(fn: Callable[[], object], samples: int) -> float:
    """Min-of-``samples`` thread CPU time in seconds, no warmup: the shared
    core of ``min_thread_cpu_ms``.

    The result is bound, the clock stopped, and only then the result
    dropped: discarding a large return value is the CALLER's CPU (the
    ``Py_DECREF`` cascade and the allocator work it triggers), not the
    measured call's, so the teardown happens outside the timed window.
    Binding instead of discarding also keeps at most one result alive at
    a time, so peak RSS stays bounded to a single call's return."""
    best = float("inf")
    for _ in range(samples):
        best = min(best, _thread_cpu_seconds(fn))
    return best


def min_thread_cpu_pair_ms(
    small: Callable[[], object],
    large: Callable[[], object],
    *,
    samples: int = 3,
) -> tuple[float, float]:
    """Min-of-``samples`` THREAD CPU milliseconds for two ops of one work
    class at different sizes, the faster side repeated per sample so both
    sides span the same thread-CPU duration: ``(small_ms_per_call,
    large_ms_per_call)``.

    ``min_thread_cpu_ms``'s equal-span twin for pairs at two sizes: thread
    CPU already excludes runner descheduling, and repeating the shorter side
    to the longer side's CPU span equalises exposure to frequency shifts and
    per-call overhead so a shared effect inflates both sides together. The
    repeat counts come from two warm calibration draws per side (minimum),
    never from the reported samples; each reported side is divided by its
    repeats and keeps its minimum across samples. Return values are dropped
    outside each call's clock window."""
    small()
    large()
    small_s = _min_thread_cpu_seconds(small, 2)
    large_s = _min_thread_cpu_seconds(large, 2)
    small_repeats = large_repeats = 1
    if small_s > 0.0 and large_s > 0.0:
        if small_s <= large_s:
            small_repeats = max(1, round(large_s / small_s))
        else:
            large_repeats = max(1, round(small_s / large_s))
    small_best = large_best = float("inf")
    for _ in range(samples):
        small_total = sum(_thread_cpu_seconds(small) for _ in range(small_repeats))
        small_best = min(small_best, small_total / small_repeats)
        large_total = sum(_thread_cpu_seconds(large) for _ in range(large_repeats))
        large_best = min(large_best, large_total / large_repeats)
    return small_best * 1000.0, large_best * 1000.0


def assert_growth_within(
    small_ms: float,
    large_ms: float,
    *,
    allowed: float,
    label: str,
    claim: str,
) -> None:
    """Assert an already-measured calling-thread CPU pair stays under
    ``allowed`` times the small side: the single ratio message shared by every
    growth cell."""
    assert large_ms < allowed * small_ms, (
        f"{label}: {large_ms:.2f}ms of CPU vs {small_ms:.2f}ms "
        f"(ratio {large_ms / small_ms:.2f}x, allowed {allowed:.1f}x): {claim}"
    )


def assert_grows_within(
    small: Callable[[], object],
    large: Callable[[], object],
    *,
    allowed: float,
    label: str,
    claim: str,
    samples: int = 2,
) -> None:
    """The growth cells' gate: measure ``small`` and ``large`` in the calling
    thread's CPU time with ``min_thread_cpu_pair_ms`` over ``samples`` samples
    and require the large side under ``allowed`` times the small side.

    Equal-span pairing protects the ratio against CPU-frequency shifts and
    warm-up between the two sides at sub-millisecond floors, the same
    rationale as the wall pair: the shorter side is repeated per sample to
    match the longer side's CPU span so shared effects inflate both sides
    together. Repair and parsing are single-threaded CPU work, so CPU time is
    the same class the wall measures minus the co-tenants: the two sizes were
    measured in wall time before, and the 100k lookahead shape's ~17ms side
    once read 10.1x the ~9ms side against its 3.5x gate with no code change.
    The CPU readings are the shapes' own work (1.1-2.1x for a linear class;
    ~4x for the escaped-delimiter and merge ladders' 4x spans) at any load."""
    small_ms, large_ms = min_thread_cpu_pair_ms(small, large, samples=samples)
    assert_growth_within(
        small_ms, large_ms, allowed=allowed, label=label, claim=claim
    )


def assert_linear_growth(
    small_ms: float,
    large_ms: float,
    factor: float,
    gate: float = LINEAR_GATE_PER_DOUBLING,
    label: str = "the linear growth gate",
) -> None:
    """Assert an already-measured CPU pair stays under ``gate`` per
    doubling of the input: ``factor`` is the large/small size ratio, so a
    4x span allows ``gate ** 2``. The single per-doubling message every
    linear-growth cell shares."""
    allowed = gate ** math.log2(factor)
    assert large_ms < allowed * small_ms, (
        f"{label}: cost grew {small_ms:.2f}ms -> {large_ms:.2f}ms for a "
        f"{factor:g}x input ({large_ms / small_ms:.2f}x, allowed {allowed:.1f}x "
        f"at {gate:.1f}x per doubling): the path grew superlinear in the input"
    )


def assert_grows_linearly(
    small: Callable[[], object],
    large: Callable[[], object],
    *,
    factor: float,
    gate: float = LINEAR_GATE_PER_DOUBLING,
    label: str = "the linear growth cell",
) -> None:
    """Measure an equal-span calling-thread CPU pair with
    ``min_thread_cpu_pair_ms`` and judge it through
    ``assert_linear_growth`` on the first clean window over up to three
    (``first_clean_ratio``)."""

    def measure() -> tuple[float, float]:
        return min_thread_cpu_pair_ms(small, large)

    def check(cpus: Sequence[float]) -> None:
        assert_linear_growth(cpus[0], cpus[1], factor, gate, label)

    first_clean_ratio(measure, check, samples=3, label=label, unit="ms CPU")


def min_process_cpu_ms(
    fn: Callable[..., object], *args: object, samples: int = 3, warmup: int = 1
) -> float:
    """Min-of-``samples`` PROCESS CPU time in milliseconds after ``warmup``
    calls: ``min_thread_cpu_ms``' worker-inclusive twin, for CPU-bound calls
    that execute part or all of their work on a scoped worker thread (such as
    Rust's ``with_depth_headroom``).

    ``time.process_time()`` sums user and system CPU across every thread in
    this OS process while excluding wall-clock sleep and descheduling, so it
    captures work offloaded to worker threads while remaining isolated from
    other OS processes (including parallel pytest-xdist workers). Unlike
    ``min_thread_cpu_ms``, return values are discarded inside the timed
    window, so caller-side teardown is included in the reading."""
    for _ in range(warmup):
        fn(*args)
    return _min_process_cpu_seconds(lambda: fn(*args), samples) * 1000.0


def _min_process_cpu_seconds(fn: Callable[[], object], samples: int) -> float:
    """Min-of-``samples`` process CPU time in seconds, no warmup: the shared
    core of ``min_process_cpu_ms`` (return values are discarded inside the
    timed window)."""
    best = float("inf")
    for _ in range(samples):
        started = time.process_time()
        fn()
        best = min(best, time.process_time() - started)
    return best


# Process CPU clocks can be quantized (Windows advances in scheduler ticks),
# so a single fast call can read zero. Batching grows until a draw spans
# several resolution units: the first nonzero delta establishes that unit, a
# zero delta is never a measurement, and every accepted draw clears
# PROCESS_CPU_RESOLUTION_MULTIPLE units so quantization cannot dominate the
# per-call average. MAX_PROCESS_CPU_BATCH bounds the growth when a call burns
# no measurable process CPU.
PROCESS_CPU_RESOLUTION_MULTIPLE = 8
MAX_PROCESS_CPU_BATCH = 1 << 20


def min_process_cpu_per_call_ms(fn: Callable[[], object], *, samples: int = 3) -> float:
    """Min-of-``samples`` per-call PROCESS CPU milliseconds for one fast call
    on a possibly quantized clock: ``min_process_cpu_ms`` adapted for draws
    short enough to fit inside one process-CPU clock tick.

    A coarse process clock (Windows advances in scheduler ticks) can report
    zero for a single call, so calls are batched and the batch doubles until
    a draw spans ``PROCESS_CPU_RESOLUTION_MULTIPLE`` units of the clock's
    first nonzero delta. A zero delta is never accepted as a measurement,
    and batching fails with an AssertionError once the batch reaches
    ``MAX_PROCESS_CPU_BATCH`` without clearing the threshold, so a call that
    burns no measurable process CPU fails clearly instead of growing without
    bound. One untimed warm call keeps first-call setup out of the timed
    draws; each accepted sample divides its batch draw by the batch size and
    the minimum per-call cost is returned in milliseconds."""

    def measure(calls: int) -> float:
        # Process CPU time excludes ambient runner contention and still counts
        # any worker-thread CPU.
        started = time.process_time()
        for _ in range(calls):
            fn()
        return time.process_time() - started

    def refused(batch: int, elapsed: float) -> AssertionError:
        return AssertionError(
            f"process CPU measurement could not clear the clock resolution "
            f"threshold at the {batch}-call batch cap (elapsed={elapsed:.9f}s): "
            "the call burns no measurable process CPU"
        )

    measure(1)  # One untimed warm call keeps first-call setup out.
    unit: float | None = None
    batch = 1
    while True:
        elapsed = measure(batch)
        if elapsed > 0:
            if unit is None:
                unit = elapsed
            if elapsed >= PROCESS_CPU_RESOLUTION_MULTIPLE * unit:
                break
        if batch >= MAX_PROCESS_CPU_BATCH:
            raise refused(batch, elapsed)
        batch *= 2
    assert unit is not None
    best = float("inf")
    for _ in range(samples):
        while True:
            elapsed = measure(batch)
            if elapsed > 0 and elapsed >= PROCESS_CPU_RESOLUTION_MULTIPLE * unit:
                break
            # Too few ticks to trust: grow instead of admitting a tiny sample.
            if batch >= MAX_PROCESS_CPU_BATCH:
                raise refused(batch, elapsed)
            batch *= 2
        best = min(best, elapsed / batch)
    return best * 1000.0


def assert_process_cpu_grows_linearly(
    small: Callable[[], object],
    large: Callable[[], object],
    *,
    factor: float,
    gate: float = LINEAR_GATE_PER_DOUBLING,
    label: str = "the process CPU growth cell",
) -> None:
    """Measure both sides with ``min_process_cpu_ms`` (worker-thread
    inclusive) and judge them through ``assert_linear_growth`` on the first
    clean window over up to three (``first_clean_ratio``)."""

    def measure() -> list[float]:
        return [min_process_cpu_ms(small), min_process_cpu_ms(large)]

    def check(cpus: Sequence[float]) -> None:
        assert_linear_growth(cpus[0], cpus[1], factor, gate, label)

    first_clean_ratio(measure, check, samples=3, label=label, unit="ms CPU")


def assert_linear_sweep[T](
    build: Callable[[int], T],
    call: Callable[[T], object],
    *,
    sizes: Sequence[float] = (1, 2, 4, 8),
    gate: float = LINEAR_GATE_PER_DOUBLING,
    label: str = "the linear size sweep",
) -> None:
    """Assert ``call`` stays linear across a size sweep (sizes in MiB).

    Every input is built ONCE, OUTSIDE the timer: a corpus build is a
    Python allocation, so timing it would add a per-byte constant to both
    sides of every ratio and dilute the growth signal. Each adjacent pair
    keeps its own equal-span calling-thread CPU measurement
    (``min_thread_cpu_pair_ms``), and every pair must hold the per-doubling
    gate on the first clean window over up to three (``first_clean_ratio``)."""
    texts = [build(int(mib * _MIB)) for mib in sizes]

    def measure() -> list[float]:
        cpus: list[float] = []
        for small_text, large_text in zip(texts, texts[1:], strict=False):
            small_ms, large_ms = min_thread_cpu_pair_ms(
                lambda text=small_text: call(text),
                lambda text=large_text: call(text),
            )
            cpus.extend([small_ms, large_ms])
        return cpus

    def check(cpus: Sequence[float]) -> None:
        assert_linear_growth(cpus[0], cpus[1], 2, gate, label)

    first_clean_ratio(measure, check, samples=3, label=label, unit="ms CPU")


def assert_bounded[T](
    call: Callable[[], T],
    ceiling_s: float,
    *,
    samples: int = DEFAULT_SAMPLES,
    label: str = "the call",
) -> T | None:
    """The load-robust absolute-wall band: run ``call`` up to ``samples``
    times, pass on the first sample whose wall is under ``ceiling_s``,
    return that sample's result. The single-shot assert this replaces
    (``start = ...; call(); assert elapsed < ceiling``) fails when one
    scheduler hit lands on its only sample; a real regression inflates
    every sample, so the ceiling keeps its teeth (red-side proof:
    tests/test_loop_harness.py). ``call`` may raise its own expected
    exception (a deadline cell's ``TimeoutError``); anything else
    propagates immediately."""
    walls: list[float] = []
    for _ in range(samples):
        started = time.monotonic()
        try:
            result = call()
        except BaseException:
            walls.append(time.monotonic() - started)
            raise
        wall = time.monotonic() - started
        if wall < ceiling_s:
            return result
        walls.append(wall)
    detail = ", ".join(f"{w * 1000:.0f}ms" for w in walls)
    raise AssertionError(
        f"{label} took {detail} over {samples} samples, every one over the "
        f"{ceiling_s * 1000:.0f}ms ceiling: the bounded pass regressed "
        "(not a transient scheduler hit; see tests/loop_harness.py)"
    )

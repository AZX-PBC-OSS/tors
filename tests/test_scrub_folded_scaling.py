"""Equal-span thread-CPU growth gates for folded redaction shapes.

Allocation counts alone miss a CPU-only quadratic rescan, such as
`nfkc_renderless` deleting the newlines in repeated Authorization headers and
re-walking the merged line from every header. Every cell measures the calling
thread's CPU time over the ``200 / 400 / 800 / 1600 / 3200`` repeat ladder (or
the matching shape ladder), repeating the shorter side to match the longer
side's CPU span so shared frequency/jitter effects inflate both sides together
(``loop_harness.min_thread_cpu_pair_ms``), and judges each doubling through
``loop_harness.first_clean_ratio`` against a ``<= 3.0x`` per-doubling linear
bound. Every cell carries the ``timing`` marker so the dedicated CI lane runs
it without exposing the fast matrix legs to load-sensitive ratios.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Sequence

import pytest

import tors
from loop_harness import first_clean_ratio, min_thread_cpu_pair_ms

LINEAR_GATE_PER_DOUBLING = 3.0
REPEAT_LADDER = (200, 400, 800, 1_600, 3_200)


def _assert_linear_per_doubling(
    small_ms: float,
    large_ms: float,
    factor: int,
    gate: float,
    label: str,
) -> None:
    allowed = gate ** math.log2(factor)
    assert large_ms <= allowed * small_ms, (
        f"{label}: cost grew {small_ms:.2f}ms -> {large_ms:.2f}ms for a "
        f"{factor}x input ({large_ms / small_ms:.2f}x, allowed {allowed:.1f}x "
        f"at {gate:.1f}x per doubling): the path grew superlinear in the input"
    )


def _assert_thread_cpu_ladder(
    label: str,
    build: Callable[[int], str],
    expected: Callable[[int], str],
    call: Callable[[str], str],
    *,
    sizes: Sequence[int] = REPEAT_LADDER,
) -> None:
    texts = [build(count) for count in sizes]
    for count, text in zip(sizes, texts, strict=True):
        out = call(text)
        assert out == expected(count), f"{label} output mismatch at {count} repeats"
        assert call(out) == out, f"{label} is not a fixed point at {count} repeats"

    def measure() -> list[float]:
        readings: list[float] = []
        for small_text, large_text in zip(texts, texts[1:], strict=False):
            small_ms, large_ms = min_thread_cpu_pair_ms(
                lambda text=small_text: call(text),
                lambda text=large_text: call(text),
            )
            readings.extend((small_ms, large_ms))
        return readings

    def check(pair: Sequence[float]) -> None:
        _assert_linear_per_doubling(
            pair[0],
            pair[1],
            2,
            LINEAR_GATE_PER_DOUBLING,
            label,
        )

    first_clean_ratio(measure, check, samples=3, label=label)


def _compiled_redactor(rule_name: str) -> tors.CompiledRedactor:
    return tors.CompiledRedactor(
        [tors.Rule.builtin("redactor_rule", f"log:{rule_name}")],
        max_rounds=2,
    )


def _surfaces(rule_name: str) -> list[tuple[str, Callable[[str], str]]]:
    redactor = _compiled_redactor(rule_name)
    return [
        (
            "scrub_log_text",
            lambda text: tors.scrub_log_text(text, [rule_name]),
        ),
        ("CompiledRedactor.scrub", redactor.scrub),
        (
            "CompiledRedactor.scrub_folded",
            lambda text: redactor.scrub_folded(text, mode="nfkc_renderless"),
        ),
    ]


def auth_lines(count: int) -> str:
    return "Authorization: a key=b\n" * count


def expected_auth_lines(count: int) -> str:
    return "Authorization: a ***\n" * count


def expected_folded_auth_lines(count: int) -> str:
    return "\n".join(["Authorization: a ***"] * count)


def expected_masked_auth_lines(count: int) -> str:
    return "Authorization: ***\n" * count


def expected_folded_masked_auth_lines(count: int) -> str:
    # Renderless folding drops the newline boundaries and the strict mask
    # compacts the merged run; the exact folded bytes keep count-1 masked lines.
    return "\n".join(["Authorization: ***"] * (count - 1))


def bare_cookie_auth(count: int) -> str:
    return "Authorization: Bearer Cookie: sid=s1 " * count


def expected_bare_cookie_auth(count: int) -> str:
    return "Authorization: Bearer *** sid=s1 " * count


def alternating_cookie_auth(count: int) -> str:
    return (
        "\"Authorization: Bearer Cookie: sid=s1 \" 'Authorization: Bearer Cookie: sid=s1 ' "
    ) * count


def expected_alternating_cookie_auth(count: int) -> str:
    return ("\"Authorization: Bearer *** sid=s1 \" 'Authorization: Bearer *** sid=s1 ' ") * count


def expected_strict_alternating_cookie_auth(count: int) -> str:
    return ("\"Authorization: Bearer ***\" 'Authorization: Bearer ***' ") * count


def serialized_header_array(count: int) -> str:
    elements = [f'"Bearer SECRET{index}"' for index in range(count)]
    return '{"authorization": [' + ", ".join(elements) + "]}"


def expected_serialized_header_array(count: int) -> str:
    return '{"authorization": [' + ", ".join(['"Bearer ***"'] * count) + "]}"


def quoted_auth_list(count: int) -> str:
    return 'Authorization: CustomScheme "SECRET111", "SECRET222"\n' * count


def expected_quoted_auth_list(count: int) -> str:
    return "Authorization: CustomScheme ***\n" * count


def expected_folded_quoted_auth_list(count: int) -> str:
    return "\n".join(["Authorization: CustomScheme ***"] * count)


def expected_strict_quoted_auth_lines(count: int) -> str:
    return "Authorization: ***\n" * count


def expected_folded_strict_quoted_auth_lines(count: int) -> str:
    return "\n".join(["Authorization: ***"] * count)


@pytest.mark.timing
@pytest.mark.parametrize("rule_name", ["auth_headers", "auth_headers_strict"])
def test_repeated_auth_lines_stay_linear(rule_name: str) -> None:
    for surface, call in _surfaces(rule_name):
        if rule_name == "auth_headers":
            expected = (
                expected_folded_auth_lines
                if surface == "CompiledRedactor.scrub_folded"
                else expected_auth_lines
            )
        elif surface == "CompiledRedactor.scrub_folded":
            expected = expected_folded_masked_auth_lines
        else:
            expected = expected_masked_auth_lines
        _assert_thread_cpu_ladder(
            f"repeated auth lines under log:{rule_name} through {surface}",
            auth_lines,
            expected,
            call,
        )


@pytest.mark.timing
@pytest.mark.parametrize("rule_name", ["auth_headers", "auth_headers_strict"])
@pytest.mark.parametrize("shape", ["bare-cookie-auth", "alternating-wrappers"])
def test_cookie_auth_shapes_stay_linear(rule_name: str, shape: str) -> None:
    if shape == "bare-cookie-auth":
        build = bare_cookie_auth
        expected = (
            expected_bare_cookie_auth
            if rule_name == "auth_headers"
            else lambda _count: "Authorization: Bearer ***"
        )
    else:
        build = alternating_cookie_auth
        expected = (
            expected_alternating_cookie_auth
            if rule_name == "auth_headers"
            else expected_strict_alternating_cookie_auth
        )
    for surface, call in _surfaces(rule_name):
        _assert_thread_cpu_ladder(
            f"{shape} under log:{rule_name} through {surface}",
            build,
            expected,
            call,
        )


@pytest.mark.timing
@pytest.mark.parametrize("rule_name", ["auth_headers", "auth_headers_strict"])
@pytest.mark.parametrize("shape", ["serialized-array", "quoted-list"])
def test_serialized_arrays_and_quoted_lists_stay_linear(rule_name: str, shape: str) -> None:
    build = serialized_header_array if shape == "serialized-array" else quoted_auth_list
    for surface, call in _surfaces(rule_name):
        if shape == "serialized-array":
            expected = expected_serialized_header_array
        elif rule_name == "auth_headers":
            expected = (
                expected_folded_quoted_auth_list
                if surface == "CompiledRedactor.scrub_folded"
                else expected_quoted_auth_list
            )
        elif surface == "CompiledRedactor.scrub_folded":
            expected = expected_folded_strict_quoted_auth_lines
        else:
            expected = expected_strict_quoted_auth_lines
        _assert_thread_cpu_ladder(
            f"{shape} under log:{rule_name} through {surface}",
            build,
            expected,
            call,
        )

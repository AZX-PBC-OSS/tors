"""Regression corpus runner: loads ``tests/regression_corpus/manifest.toml``
and asserts every entry's functional invariant over its minimal repro payload,
with wall-clock and heartbeat-gap checks separated into the ``@pytest.mark.timing``
lane so functional/output assertions always run in default ``pytest``.

Status semantics (see the manifest header):
* ``fixed-on-main`` — the invariant must keep holding; a failure is a hard
  regression.
* ``live`` — the invariant is currently violated on main; a violation folds
  into a documented xfail naming the issue.
"""

from __future__ import annotations

import threading
import time
import tomllib
from collections.abc import Sequence
from pathlib import Path

import peak_rss
import pytest
from test_memory_spike_guards import _MIB, _run_child

import tors
from loop_harness import first_clean

CORPUS = Path(__file__).parent / "regression_corpus"
_MANIFEST = tomllib.loads((CORPUS / "manifest.toml").read_text(encoding="utf-8"))


def _wall_s(fn) -> float:
    started = time.perf_counter()
    fn()
    return time.perf_counter() - started


def _assert_wall_under(fn, limit_s: float, label: str) -> float:
    """Load-fair wall ceiling via ``loop_harness.first_clean`` (samples=3)."""

    def check(wall: float) -> None:
        assert wall < limit_s, f"{label} took {wall:.2f}s (limit {limit_s}s)"

    return first_clean(lambda: _wall_s(fn), check, samples=3, label=label)


def _splice(text: str) -> str:
    """Remove the corpus's ``%%`` splice marker before passing text to scanners."""
    return text.replace("%%", "")


def _payload(name: str) -> str:
    return _splice((CORPUS / name).read_text(encoding="utf-8"))


def _run_case(case: dict, check) -> None:
    """Run one corpus invariant check, folding ``live`` violations into xfail
    and failing hard on ``fixed-on-main`` regressions."""
    try:
        check()
    except AssertionError as exc:
        if case["status"] == "live":
            issue = case.get("issue", 0)
            detail = f" (tracked #{issue})" if issue else ""
            pytest.xfail(f"{case['id']} is live{detail} on this tree: {exc}")
        raise


# --- per-surface functional invariant checks ---------------------------------


def _check_scrub_pii_functional(case: dict) -> None:
    text = _payload(case["file"])
    out = tors.scrub_pii(text)
    for needle in case["params"].get("needles", []):
        needle = _splice(needle)
        assert needle not in out, f"the credential survived the scrub: {needle[:30]!r}"


def _check_scrub_pii_multi_functional(case: dict) -> None:
    params = case["params"]
    for name, needle in zip(params["files"], params["needles"], strict=True):
        text = _payload(name)
        out = tors.scrub_pii(text)
        needle = _splice(needle)
        assert needle not in out, (
            f"the credential survived the scrub: {needle[:40]!r} ({name})"
        )


def _check_minhash_functional(case: dict) -> None:
    text = (CORPUS / case["file"]).read_text(encoding="utf-8")
    params = case["params"]
    with pytest.raises(ValueError) as ei:
        tors.minhash_signature(
            text, num_perm=params["num_perm"], shingle_size=params["shingle_size"]
        )
    assert "shingle" in str(ei.value).lower(), f"the refusal did not name the knob: {ei.value}"
    sig = tors.minhash_signature(
        text, num_perm=params["num_perm"], shingle_size=params["under_ceiling_shingle_size"]
    )
    assert len(sig) == params["num_perm"]


def _check_masked_functional(case: dict) -> None:
    text = (CORPUS / case["file"]).read_text(encoding="utf-8")
    params = case["params"]
    value = params["value_char"] * params["value_repeat"]
    out = tors.replace_many_masked(text, {params["key"]: value}, params["mask"])
    assert len(out) == len(text), (
        f"the masked output is not length-preserving: {len(out)} vs {len(text)}"
    )


def _check_chunk_text_overlap_functional(case: dict) -> None:
    text = (CORPUS / case["file"]).read_text(encoding="utf-8")
    n = len(text)
    m = n // 2
    chunks = tors.chunk_text(text, m, overlap=m - 1)
    assert len(chunks) == n - m + 1


def _check_chunk_hierarchical_functional(case: dict) -> None:
    text = (CORPUS / case["file"]).read_text(encoding="utf-8")
    params = case["params"]
    chunks = tors.chunk_hierarchical(
        text, params["max_chars"], separators=params["separators"], overlap=params["overlap"]
    )
    for start, end in chunks:
        for sep in params["separators"]:
            assert text[start:end] != sep, (
                f"the chunk ({start}, {end}) is the separator {sep!r} itself"
            )


def _check_documents_to_text_functional(case: dict) -> None:
    import tors.documents as documents

    data = (CORPUS / case["file"]).read_bytes()
    fmt = case["params"]["format"]
    resolved, text = documents.to_text(data=data, format=fmt)
    assert resolved.value == fmt
    assert len(text) > 0


class _LyingSequence(Sequence):
    """A Sequence whose ``__len__`` lies by an attacker-chosen amount."""

    def __init__(self, claimed_len: int) -> None:
        self._claimed = claimed_len

    def __len__(self) -> int:
        return self._claimed

    def __getitem__(self, i: int):
        raise IndexError


def _check_lying_len_functional(case: dict) -> None:
    claimed = case["params"]["claimed_len"]
    liars = {
        "scrub_pii_rules": lambda: tors.scrub_pii("x", rules=_LyingSequence(claimed)),
        "chunk_hierarchical_separators": lambda: tors.chunk_hierarchical(
            "a b", 2, separators=_LyingSequence(claimed)
        ),
    }
    for name, call in liars.items():
        try:
            call()
        except BaseException as exc:  # noqa: BLE001 — the panic class IS the finding
            assert isinstance(exc, Exception), (
                f"{name}: the refusal is uncatchable ({type(exc).__module__}."
                f"{type(exc).__name__}); a lying __len__ must produce a catchable "
                "ValueError, not a PanicException"
            )


def _check_shared_ref_schema_functional(case: dict) -> None:
    doc = (CORPUS / case["file"]).read_text(encoding="utf-8")
    doublings = case["params"]["doublings"]
    setup = f"x = None\nfor _ in range({doublings}):\n    x = [x, x]\n"
    kind, message, peak_kib, source, _done = _run_child(
        f"output = tors.repair_json_loads({doc!r}, schema={{'enum': x}})",
        setup=setup,
        belt=2 * 1024 * _MIB,
        timeout=case["params"]["timeout_s"],
    )
    assert kind not in ("TIMEOUT", "DEAD"), (
        f"the shared-ref schema walk did not terminate within the belt (child outcome "
        f"{kind}): the walk has no total-node cap"
    )
    assert kind == "ValueError", f"expected a catchable walk-ceiling refusal, got {kind}: {message}"
    peak_rss.skip_unmeasurable_peak(source)
    assert peak_kib < 512 * 1024, f"the refusal arrived after expanding the graph ({peak_kib} kB)"


def _check_replace_many_amplify_functional(case: dict) -> None:
    text = (CORPUS / case["file"]).read_text(encoding="utf-8")
    params = case["params"]
    value = params["value_char"] * params["value_repeat"]
    input_bytes = len(text) + len(value)
    ceiling_kib = (params["peak_ceiling_x_input"] * input_bytes) // 1024 + 64 * 1024
    kind, message, peak_kib, source, _done = _run_child(
        f"output = tors.replace_many({text!r}, {{'a': {value!r}}})",
        timeout=30.0,
    )
    assert kind not in ("TIMEOUT", "DEAD"), f"the amplification child hung or died: {kind}"
    assert kind == "ValueError", (
        f"expected the documented output-ceiling refusal, got {kind}: {message}"
    )
    peak_rss.skip_unmeasurable_peak(source)
    assert peak_kib < ceiling_kib, (
        f"peak {peak_kib / 1024:.0f} MiB exceeds the input-tied ceiling "
        f"{ceiling_kib / 1024:.0f} MiB: the output scaled with the amplification"
    )


def _check_deadline_enum_functional(case: dict) -> None:
    params = case["params"]
    doc = (CORPUS / case["file"]).read_text(encoding="utf-8")
    members = [("a" * params["member_len"]) + str(i) for i in range(params["member_count"])]
    with pytest.raises((TimeoutError, ValueError)):
        tors.repair_json_loads(doc, schema={"enum": members}, deadline_ms=params["deadline_ms"])


def _check_wide_schema_functional(case: dict) -> None:
    doc = (CORPUS / case["file"]).read_text(encoding="utf-8")
    params = case["params"]
    schema = {
        "type": "object",
        "properties": {f"k{i}": {"type": "string"} for i in range(params["properties"])},
    }
    out = tors.repair_json_loads(doc, schema=schema)
    assert len(out) == params["doc_properties"]


_FUNCTIONAL_CHECKS = {
    "scrub_pii": _check_scrub_pii_functional,
    "scrub_pii_multi": _check_scrub_pii_multi_functional,
    "minhash_signature": _check_minhash_functional,
    "replace_many_masked": _check_masked_functional,
    "chunk_text_overlap": _check_chunk_text_overlap_functional,
    "chunk_hierarchical": _check_chunk_hierarchical_functional,
    "documents_to_text": _check_documents_to_text_functional,
    "lying_len": _check_lying_len_functional,
    "shared_ref_schema": _check_shared_ref_schema_functional,
    "replace_many_amplify": _check_replace_many_amplify_functional,
    "deadline_enum": _check_deadline_enum_functional,
    "wide_schema": _check_wide_schema_functional,
}


# --- per-surface wall-clock timing checks ------------------------------------


def _check_scrub_pii_timing(case: dict) -> None:
    text = _payload(case["file"])
    _assert_wall_under(
        lambda: tors.scrub_pii(text), case["params"]["wall_limit_s"], "the scrub"
    )


def _check_minhash_timing(case: dict) -> None:
    text = (CORPUS / case["file"]).read_text(encoding="utf-8")
    params = case["params"]
    _assert_wall_under(
        lambda: tors.minhash_signature(
            text, num_perm=params["num_perm"], shingle_size=params["under_ceiling_shingle_size"]
        ),
        5.0,
        "the under-ceiling call",
    )


def _check_masked_timing(case: dict) -> None:
    text = (CORPUS / case["file"]).read_text(encoding="utf-8")
    params = case["params"]
    value = params["value_char"] * params["value_repeat"]
    _assert_wall_under(
        lambda: tors.replace_many_masked(text, {params["key"]: value}, params["mask"]),
        params["wall_limit_s"],
        "the masked replace",
    )


def _check_chunk_text_overlap_timing(case: dict) -> None:
    text = (CORPUS / case["file"]).read_text(encoding="utf-8")
    n = len(text)
    m = n // 2
    _assert_wall_under(
        lambda: tors.chunk_text(text, m, overlap=m - 1),
        case["params"]["wall_limit_s"],
        "the chunk pass",
    )


def _check_documents_to_text_timing(case: dict) -> None:
    import tors.documents as documents

    data = (CORPUS / case["file"]).read_bytes()
    fmt = case["params"]["format"]
    _assert_wall_under(
        lambda: documents.to_text(data=data, format=fmt),
        case["params"]["wall_limit_s"],
        "to_text",
    )


def _check_deadline_enum_timing(case: dict) -> None:
    params = case["params"]
    doc = (CORPUS / case["file"]).read_text(encoding="utf-8")
    members = [("a" * params["member_len"]) + str(i) for i in range(params["member_count"])]
    budget_s = params["deadline_ms"] / 1000.0

    def measure() -> float:
        started = time.perf_counter()
        with pytest.raises((TimeoutError, ValueError)):
            tors.repair_json_loads(
                doc, schema={"enum": members}, deadline_ms=params["deadline_ms"]
            )
        return time.perf_counter() - started

    def check(elapsed: float) -> None:
        assert elapsed < params["overshoot_limit_x"] * budget_s, (
            f"the deadline escape: {elapsed * 1000:.0f}ms elapsed against a "
            f"{params['deadline_ms']}ms budget ({elapsed / budget_s:.0f}x overshoot)"
        )

    first_clean(measure, check, samples=3, label="the deadline-enum overshoot cell")


def _check_wide_schema_timing(case: dict) -> None:
    doc = (CORPUS / case["file"]).read_text(encoding="utf-8")
    params = case["params"]
    schema = {
        "type": "object",
        "properties": {f"k{i}": {"type": "string"} for i in range(params["properties"])},
    }
    _assert_wall_under(
        lambda: tors.repair_json_loads(doc, schema=schema),
        params["wall_limit_s"],
        "the schema-aware repair",
    )


_TIMING_CHECKS = {
    "scrub_pii": _check_scrub_pii_timing,
    "minhash_signature": _check_minhash_timing,
    "replace_many_masked": _check_masked_timing,
    "chunk_text_overlap": _check_chunk_text_overlap_timing,
    "documents_to_text": _check_documents_to_text_timing,
    "deadline_enum": _check_deadline_enum_timing,
    "wide_schema": _check_wide_schema_timing,
}


def _has_timing_check(case: dict) -> bool:
    surface = case["surface"]
    if surface == "scrub_pii":
        return "wall_limit_s" in case["params"]
    return surface in _TIMING_CHECKS


_FUNCTIONAL_CASES = [
    case for case in _MANIFEST["cases"] if case["surface"] != "utf8_byte_len_starve"
]
_TIMING_CASES = [case for case in _FUNCTIONAL_CASES if _has_timing_check(case)]


@pytest.mark.parametrize(
    "case",
    _FUNCTIONAL_CASES,
    ids=[case["id"] for case in _FUNCTIONAL_CASES],
)
def test_regression_corpus(case: dict) -> None:
    _run_case(case, lambda: _FUNCTIONAL_CHECKS[case["surface"]](case))


@pytest.mark.timing
@pytest.mark.parametrize(
    "case",
    _TIMING_CASES,
    ids=[case["id"] for case in _TIMING_CASES],
)
def test_regression_corpus_timing(case: dict) -> None:
    _run_case(case, lambda: _TIMING_CHECKS[case["surface"]](case))


# --- loop-responsiveness timing check ----------------------------------------


@pytest.mark.timing
def test_utf8_byte_len_fresh_string_gil_fairness() -> None:
    """A worker thread looping ``utf8_byte_len`` over fresh (uncacheable) large
    non-ASCII slices must leave a co-resident heartbeat at heartbeat granularity."""
    cases = {c["id"]: c for c in _MANIFEST["cases"]}
    case = cases["utf8-byte-len-fresh-string-gil-fairness"]

    text = (CORPUS / case["file"]).read_text(encoding="utf-8")
    params = case["params"]

    def sample() -> float:
        deadline = time.monotonic() + params["seconds"]
        gaps: list[float] = []
        stop = threading.Event()

        def heartbeat() -> None:
            last = time.monotonic()
            while not stop.is_set():
                time.sleep(params["heartbeat_ms"] / 1000.0)
                now = time.monotonic()
                gaps.append(now - last)
                last = now

        def worker() -> None:
            while time.monotonic() < deadline:
                tors.utf8_byte_len(text[1:])  # fresh slice: cache never hits

        beat = threading.Thread(target=heartbeat)
        work = threading.Thread(target=worker)
        beat.start()
        work.start()
        work.join()
        stop.set()
        beat.join()
        return max(gaps) * 1000.0

    def check(worst_gap_ms: float) -> None:
        assert worst_gap_ms < params["max_gap_ms"], (
            f"the heartbeat's worst gap was {worst_gap_ms:.0f}ms (limit "
            f"{params['max_gap_ms']}ms): the fresh-string lane starved the "
            "co-resident loop"
        )

    _run_case(
        case,
        lambda: first_clean(sample, check, samples=3, label="utf8_byte_len GIL fairness"),
    )

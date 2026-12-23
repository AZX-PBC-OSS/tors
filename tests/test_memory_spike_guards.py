"""Peak-memory guards for the amplification shapes: a small adversarial
input whose OUTPUT (or walk) is a large multiple of the input's size.
These pin the memory bounds for unbounded string expansion (a 40GB string
built from a 1KB input), shared-ref schema walks exploding to 2^n nodes,
and the PEM-flood lane's peak — the harness that catches unbounded
amplification wherever its ceiling lands.

DESIGN — why /proc VmHWM and not tracemalloc: the amplification happens
in Rust (a 40GB `String` allocation, a 2^n node walk over Rust values);
`tracemalloc` sees only the Python heap and would report a quiet floor
while the process balloons. The codebase's Rust-side memory oracle is
the disposable-child discipline (tests/test_documents_resource_bounds.py):
run the amplification in a subprocess, read VmHWM (peak RSS) from
the child's own /proc/self/status, assert the peak in the parent. Where
procfs does not exist the child reports the ru_maxrss fallback WITH its
source and the parent skips the bound (tests/peak_rss.py): a bound read
from that fork-inherited, byte-scaled watermark would judge a measurement
the host cannot make. The children are disposable by design: the shapes under test must never
balloon the pytest process. Where the shape can hang or signal-die, the
child additionally runs under an RLIMIT_AS belt, the same belt
tests/test_documents_resource_bounds.py's probes use.

CONTRACT PINNING — these guards assert the SAFE behavior: a catchable
ValueError past the documented ceiling ("ValueError past a documented
ceiling, allocated nothing") AND a peak tied to input bytes, not to the
amplification factor. Any regression back to unbounded allocation or
hangs fails loudly.

Where the ValueError contract tests slot in: the ceilings'
own surfaces — tests/test_replace_many.py (output-size ceiling),
tests/test_json_repair_schema_hostility.py (the schema walk's node cap),
tests/test_scrub_pii.py — own those pins; the corpus canary
(tests/regression_corpus/ + tests/test_regression_corpus.py) carries the same
shapes as minimal repros.
"""

from __future__ import annotations

import subprocess
import sys

import peak_rss

_MIB = 1024 * 1024
_KILL_SIGNALS = (-9, -6, 137, 134)

# The child template: run one amplification call, report the outcome and
# the child's own peak RSS as one parseable line. VmHWM is read AFTER the
# call: peak-RSS-since-start, which is exactly the quantity the ceiling
# bounds. The RLIMIT_AS belt (set when the env var says so) keeps a live
# amplification from pressuring the host instead of dying cleanly.
_CHILD_TEMPLATE = """\
import resource, sys
belt = int(sys.argv[1])
if belt:
    # The belt is Linux-shaped: off Linux lowering RLIMIT_AS below the
    # current limit raises at setrlimit itself, and it does not constrain
    # malloc the same way on macOS. Crash protection, not an assertion.
    try:
        resource.setrlimit(resource.RLIMIT_AS, (belt, belt))
    except (ValueError, OSError):
        pass
import tors
{setup}output = None
try:
    {call}
    kind = "OK"
    message = ""
except BaseException as exc:
    kind = type(exc).__name__
    message = str(exc)[:200]
{peak_reader}
hwm, hwm_source = _peak_kib()
print(f"RESULT|{kind}|{message}|{hwm}|{hwm_source}")
"""


def _run_child(call: str, setup: str = "", *, belt: int = 0, timeout: float = 60.0):
    """Run one amplification child; return (kind, message, peak_kib, done).
    A child that dies (belt abort, signal) reports kind="DEAD" with the
    return code; a child that hangs reports kind="TIMEOUT"."""
    code = (
        _CHILD_TEMPLATE.replace("{peak_reader}", peak_rss.CHILD_PEAK_KIB)
        .replace("{setup}", setup)
        .replace("{call}", call)
    )
    try:
        done = subprocess.run(
            [sys.executable, "-c", code, str(belt)],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return "TIMEOUT", "", 0, "", None
    found = [ln for ln in done.stdout.splitlines() if ln.startswith("RESULT|")]
    if not found:
        return "DEAD", done.stderr[-300:], 0, "", done
    parts = found[-1].split("|", 4)
    return parts[1], parts[2], int(parts[3]), parts[4], done


def _assert_alive(kind: str, message: str, done) -> None:
    assert kind not in ("DEAD",), (
        f"the amplification child died by signal/abort rc="
        f"{getattr(done, 'returncode', '?')}: the shape is not catchable: {message}"
    )


# --- replace_many's unbounded output -----------------------------------------------
#
# The documented contract: an output size past the ceiling raises ValueError
# BEFORE allocating (with try_reserve so a sub-ceiling allocator refusal is
# also catchable). The guard's amplification: 10,000 matches x a 100KB value
# = ~1GB of output from ~110KB of input — a ~9,000x factor. The ceiling is
# tied to the INPUT (100x input bytes + the interpreter's own baseline), not
# to the amplification factor, so an unbounded build (1GB) trips it by ~90x
# while any ceiling-respecting behavior passes.


def _assert_replace_output_refusal(call: str, text: str, value: str) -> None:
    """Run one amplified replace in a disposable child and assert the
    documented refusal arrived before the output was built: a catchable
    ValueError, with the peak tied to the input bytes rather than to the
    ~9,000x amplification factor."""
    input_bytes = len(text) + len(value) + 8
    ceiling_kib = (100 * input_bytes) // 1024 + 64 * 1024  # + 64 MiB baseline slack
    kind, message, peak_kib, source, done = _run_child(call, timeout=60.0)
    _assert_alive(kind, message, done)
    assert kind == "ValueError", (
        f"expected the documented ceiling refusal, got {kind}: {message}"
    )
    peak_rss.skip_unmeasurable_peak(source)
    assert peak_kib < ceiling_kib, (
        f"peak {peak_kib / 1024:.0f} MiB exceeds the input-tied ceiling "
        f"{ceiling_kib / 1024:.0f} MiB: the refusal arrived after the allocation"
    )
    # Units: peak_kib is KiB, input_bytes is bytes, so compare in bytes
    # (an earlier spelling divided by _MIB and compared against KiB, off by
    # 1024).
    assert peak_kib * 1024 < 9000 * input_bytes, (
        "the peak scaled with the amplification factor, not the input"
    )


class TestReplaceManyOutputPeakBounded:
    def test_short_key_huge_value_peak_is_tied_to_input_not_amplification(self) -> None:
        text = "a" * 10_000
        value = "y" * 100_000
        _assert_replace_output_refusal(
            f"output = tors.replace_many({text!r}, {{'a': {value!r}}})", text, value
        )

    def test_compiled_patterns_twin_shares_the_ceiling(self) -> None:
        """The CompiledPatterns.replace_many twin shares the same output-size
        ceiling contract."""
        text = "a" * 10_000
        value = "y" * 100_000
        kind, message, peak_kib, source, done = _run_child(
            f"output = tors.CompiledPatterns(['a']).replace_many({text!r}, {{'a': {value!r}}})",
            timeout=60.0,
        )
        _assert_alive(kind, message, done)
        assert kind == "ValueError", message

    def test_compiled_patterns_replace_all_refuses_before_allocating(self) -> None:
        """The uniform compiled spelling shares the ceiling and the peak
        bound: 10,000 matches x a 100KB replacement is ~1GB of output from
        ~110KB of input, refused before the amplified buffer is built."""
        text = "a" * 10_000
        value = "y" * 100_000
        _assert_replace_output_refusal(
            f"output = tors.CompiledPatterns(['a']).replace_all({text!r}, {value!r})",
            text,
            value,
        )


# --- CompiledPatterns.find_overlapping's match budget -------------------------------
#
# The documented contract: an overlapping scan that would report more than
# `max_matches` occurrences refuses with a catchable ValueError before the result
# grows past the budget. The amplification here is the match count, not the text: 100 nested
# patterns over 5,000 characters are 495,050 occurrences (each a Rust
# `PatternMatch` plus a Python 3-tuple, ~65-85+ MiB above the interpreter peak if
# materialized unbounded, >5x the 12 MiB ceiling) from a ~10 KB input. A refusal
# after the 17th occurrence must stay at the interpreter baseline, so the ceiling
# is the child's own measured baseline plus a margin far below that amplification.


class TestOverlapMatchLimitPeakBounded:
    def test_nested_overlap_refusal_peak_stays_at_the_baseline(self) -> None:
        setup = (
            "patterns = ['a' * size for size in range(1, 101)]\n"
            "text = 'a' * 5_000\n"
            "compiled = tors.CompiledPatterns(patterns)\n"
        )
        # The baseline child runs the same setup and the one call that builds
        # the lazy overlapping automaton, on a text with no occurrence, so the
        # two children differ only in the refused scan.
        base_kind, base_message, base_peak_kib, base_source, base_done = _run_child(
            "output = compiled.find_overlapping('b', max_matches=16)",
            setup=setup,
            timeout=60.0,
        )
        _assert_alive(base_kind, base_message, base_done)
        assert base_kind == "OK", base_message

        kind, message, peak_kib, source, done = _run_child(
            "output = compiled.find_overlapping(text, max_matches=16)",
            setup=setup,
            timeout=60.0,
        )
        _assert_alive(kind, message, done)
        assert kind == "ValueError", (
            f"expected the documented match-budget refusal, got {kind}: {message}"
        )
        assert "max_matches exceeded" in message, message
        peak_rss.skip_unmeasurable_peak(base_source)
        peak_rss.skip_unmeasurable_peak(source)
        ceiling_kib = base_peak_kib + 12 * 1024
        assert peak_kib < ceiling_kib, (
            f"peak {peak_kib / 1024:.0f} MiB exceeds the child's own baseline plus "
            f"12 MiB ({ceiling_kib / 1024:.0f} MiB): the refusal arrived after the "
            "495,050-occurrence list was built"
        )


# --- repair_json's shared-ref schema walk -------------------------------------------
#
# The documented contract: the schema walk raises ValueError past a
# total-node ceiling (the content_hash MAX_WALK_NODES precedent) BEFORE
# expanding the graph. The structure is tiny (26 doubling levels of shared
# refs); the WALK is the bomb — 2^26 node visits — so the refusal is
# immediate and the peak stays at interpreter baseline.


class TestRepairJsonSharedRefSchemaPeakBounded:
    def test_shared_ref_schema_terminates_with_a_catchable_error(self) -> None:
        setup = (
            "x = None\n"
            "for _ in range(26):\n"
            "    x = [x, x]\n"
        )
        kind, message, peak_kib, source, done = _run_child(
            'output = tors.repair_json_loads("{}", schema={"enum": x})',
            setup=setup,
            belt=2 * 1024 * _MIB,
            timeout=20.0,
        )
        assert kind not in ("TIMEOUT", "DEAD"), (
            f"the shared-ref schema walk did not terminate within the guard's "
            f"20s/2GiB belt (child outcome {kind}): {message}"
        )
        assert kind == "ValueError", (
            f"expected the documented walk-ceiling refusal, got {kind}: {message}"
        )
        peak_rss.skip_unmeasurable_peak(source)
        assert peak_kib < 512 * 1024, (
            f"peak {peak_kib / 1024:.0f} MiB: the refusal arrived after expanding the graph"
        )

    def test_cycle_schema_terminates_at_the_depth_cap(self) -> None:
        """The CYCLE shape (a self-referential list): the depth cap
        (MAX_SCHEMA_WALK_DEPTH, 200) already fires on main — this pin
        holds on every branch and anchors the catchable-error half of
        the contract the shared-ref guard awaits."""
        setup = "x = []\nx.append(x)\n"
        kind, message, _peak_kib, _source, done = _run_child(
            'output = tors.repair_json_loads("{}", schema={"enum": x})',
            setup=setup,
            timeout=20.0,
        )
        _assert_alive(kind, message, done)
        assert kind == "ValueError", (
            f"a cyclic schema must refuse at the depth cap with a catchable error, "
            f"got {kind}: {message}"
        )


# --- PEM-flood peak memory ----------------------------------------------------------


class TestScrubPiiPemFloodPeakBounded:
    def test_pem_flood_peak_is_tied_to_input(self) -> None:
        """A PEM flood (all-different header words, no verifying END) must keep
        memory bounded alongside runtime: the scrub's peak must stay tied to
        the input (~600KB), not to the match structure. Unbounded per-BEGIN
        buffering trips the 30x ceiling; the measured peak sits at a few
        multiples of the input."""
        n = 20_000
        input_bytes = n * 63  # one BEGIN + one END line per header unit
        ceiling_kib = (30 * input_bytes) // 1024
        setup = (
            f"n = {n}\n"
            "text = ''.join(f'-----BEGIN K{{i}} PRIVATE KEY-----\\n' for i in range(n)) \\\n"
            "       + ''.join(f'-----END L{{i}} PRIVATE KEY-----\\n' for i in range(n))\n"
        )
        kind, message, peak_kib, source, done = _run_child(
            "output = tors.scrub_pii(text)", setup=setup, timeout=60.0
        )
        _assert_alive(kind, message, done)
        assert kind == "OK", f"the flood must scrub cleanly, got {kind}: {message}"
        peak_rss.skip_unmeasurable_peak(source)
        assert peak_kib < ceiling_kib, (
            f"peak {peak_kib / 1024:.0f} MiB exceeds the input-tied ceiling "
            f"{ceiling_kib / 1024:.0f} MiB ({input_bytes / _MIB:.1f} MiB input): the "
            "keys pass buffers per-BEGIN state that scales with the flood"
        )


# --- the python-side lane (tracemalloc), for completeness ---------------------------
#
# The amplification classes above are all Rust-side (invisible to
# tracemalloc); the one Python-side amplifier in the surface —
# chunk_hierarchical's list-of-tuples marshalling for a chunk-count-heavy
# output — is bounded by the text length itself (chunks <= total), so
# there is no Python-side unbounded-amplification shape to guard. This
# cell pins that reasoning: tracemalloc over the marshalling of a
# chunk-count-heavy call grows with the OUTPUT list only, linearly.


class TestPythonSideMarshallingIsLinear:
    def test_chunk_output_marshalling_is_bounded_by_the_text(self) -> None:
        import tracemalloc

        import tors

        text = "ab" * 50_000
        tracemalloc.start()
        chunks = tors.chunk_hierarchical(text, 2)
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert len(chunks) <= len(text) + 2, "the chunk count itself is unbounded"
        assert peak < 200 * len(text), (
            f"the Python-side marshalling peak ({peak / len(text):.0f}x the text) is not "
            "linear in the output list"
        )


# --- the grounding batch: the grounding surfaces' memory classes --------------------
#
# Both new surfaces are bounded by construction (src/grounding_impl.rs,
# src/grounded_impl.rs): ground_sentences holds one SentenceScore per
# sentence (O(text)) and marshals one dict per sentence (O(sentences),
# Python-side); grounding_coverage's DP is four reused row buffers over
# the LONGER token stream, O(max(|S|, |T|)), plus a min-sized shaping
# table (~640 KiB total at the 16384-token cap), never a materialized n*m
# matrix. The guards pin both at their amplification shapes: a child runs
# the call and reports its own peak RSS (VmHWM, the disposable-child
# discipline), the ceiling tied to input bytes with baseline slack.

class TestGroundingBatchMemoryGuards:
    def test_ground_sentences_sentence_soup_peak_is_tied_to_the_text(self) -> None:
        # 50,000 sentences from ~350 KB of input: the O(sentences) result
        # shape at its densest legal form (one two-word sentence per 7
        # bytes). A result structure NOT tied to the text size would blow
        # the input-tied ceiling; the dicts' marshalling peak is Python-
        # side, so the child measures the whole pipeline's peak.
        input_bytes = len("Ab cd. ") * 50_000
        kind, message, peak_kib, source, done = _run_child(
            "output = tors.ground_sentences(text, 'ab cd')",
            setup="text = 'Ab cd. ' * 50_000\n",
            timeout=60.0,
        )
        _assert_alive(kind, message, done)
        assert kind == "OK", f"the soup must batch cleanly, got {kind}: {message}"
        ceiling_kib = (100 * input_bytes) // 1024 + 64 * 1024
        peak_rss.skip_unmeasurable_peak(source)
        assert peak_kib < ceiling_kib, (
            f"peak {peak_kib / 1024:.0f} MiB exceeds the input-tied ceiling "
            f"{ceiling_kib / 1024:.0f} MiB ({input_bytes / _MIB:.1f} MiB input): the "
            "batch's per-sentence state is not tied to the text"
        )

    def test_grounding_coverage_peak_is_row_buffers_never_the_product_matrix(self) -> None:
        # THE amplification guard for the recall twin: two operands at the
        # DP's 16384-token cap (~100 KB each, ~200 KB of input). The
        # documented memory class is O(max(|S|, |T|)) DP scratch (four
        # reused row buffers, ~512 KiB, plus the min-sized shaping table,
        # ~128 KiB, at the cap); a materialized n*m f64 matrix at this size
        # would be ~2.1 GiB,
        # ~10,000x the input, and trip the input-tied ceiling by far.
        input_bytes = len("word ") * 16_384 * 2
        kind, message, peak_kib, source, done = _run_child(
            "output = tors.grounding_coverage(source, text)",
            setup=(
                "source = 'word ' * 16_384\n"
                "text = 'word ' * 16_384\n"
            ),
            timeout=120.0,
        )
        _assert_alive(kind, message, done)
        assert kind == "OK", f"the capped DP must complete cleanly, got {kind}: {message}"
        ceiling_kib = (100 * input_bytes) // 1024 + 64 * 1024
        peak_rss.skip_unmeasurable_peak(source)
        assert peak_kib < ceiling_kib, (
            f"peak {peak_kib / 1024:.0f} MiB exceeds the input-tied ceiling "
            f"{ceiling_kib / 1024:.0f} MiB ({input_bytes / _MIB:.1f} MiB input): the "
            "DP materialized the n*m matrix (or worse) instead of the row buffers"
        )


# --- scrub_secrets: the token-dense output lane -------------------------------------
#
# The secret-token grammars replace each span with a ~17-21-char token.
# The SHORTEST matches (a minimum Slack shape: "xoxb-1-2-a" is 10 chars
# for a 17-char token) make the OUTPUT a constant ~1.7x the input, the
# family's worst factor and a constant: never input-dependent, never
# matching-structure-dependent. The guard runs the dense
# minimum-shape lane in a disposable child and pins the peak to the
# input bytes (a few multiples of it), the same input-tied ceiling the
# PEM-flood guard uses: any per-match buffering that scales with the
# match COUNT beyond the output's own size trips it.


class TestScrubSecretsPeakIsTiedToInput:
    def test_dense_minimum_shape_peak_is_tied_to_input(self) -> None:
        """Dense minimum Slack shapes (8 MiB of "xoxb-1-2-abc" units,
        ~840k matches): the scrub's peak must stay tied to the input
        (~8 MiB and its ~1.7x token output), never to the match
        structure. A 30x-input ceiling holds the interpreter's own
        baseline; per-match buffering beyond the output trips it."""
        unit = "xoxb-1-2-abc "
        units = 8 * _MIB // len(unit)
        input_bytes = units * len(unit)
        ceiling_kib = (30 * input_bytes) // 1024
        setup = f"units = {units}\ntext = {unit!r} * units\n"
        kind, message, peak_kib, source, done = _run_child(
            "output = tors.scrub_secrets(text)", setup=setup, timeout=60.0
        )
        _assert_alive(kind, message, done)
        assert kind == "OK", f"the dense lane must scrub cleanly, got {kind}: {message}"
        peak_rss.skip_unmeasurable_peak(source)
        assert peak_kib < ceiling_kib, (
            f"peak {peak_kib / 1024:.0f} MiB exceeds the input-tied ceiling "
            f"{ceiling_kib / 1024:.0f} MiB ({input_bytes / _MIB:.1f} MiB input): the "
            "secret scan buffers per-match state that scales with the match count"
        )


# --- scrub_log_text bracket-index peak memory --------------------------------------
#
# The bracket tracker indexes only the queried line, so a short leading-closer line
# in an 8 MiB multi-line log must not scale with the whole input; a single 8 MiB
# structural-heavy line still stays within the established 30x input ceiling because
# the compact 4-byte snapshot tops and 8-byte nodes leave ample headroom.


class TestScrubLogTextBracketIndexPeakBounded:
    def test_multiline_leading_closer_peak_tracks_queried_line_not_whole_log(self) -> None:
        setup = (
            "unit = '(log line [ok] {k: v})\\n'\n"
            "text = unit * (8 * 1024 * 1024 // len(unit)) + '(Authorization: ) status=200\\n'\n"
        )
        base_kind, base_msg, base_peak_kib, base_source, base_done = _run_child(
            "output = len(text)", setup=setup, timeout=60.0
        )
        _assert_alive(base_kind, base_msg, base_done)
        assert base_kind == "OK", base_msg

        kind, message, peak_kib, source, done = _run_child(
            "output = tors.scrub_log_text(text, ['auth_headers_strict'])",
            setup=setup,
            timeout=60.0,
        )
        _assert_alive(kind, message, done)
        assert kind == "OK", f"multi-line scrub must succeed, got {kind}: {message}"
        peak_rss.skip_unmeasurable_peak(base_source)
        peak_rss.skip_unmeasurable_peak(source)
        ceiling_kib = base_peak_kib + 32 * 1024
        assert peak_kib < ceiling_kib, (
            f"peak {peak_kib / 1024:.0f} MiB exceeds baseline + 32 MiB "
            f"({ceiling_kib / 1024:.0f} MiB): a leading closer on one short line "
            "must not index the whole multi-line log"
        )

    def test_single_line_structural_log_peak_is_bounded_by_input(self) -> None:
        n = 4 * _MIB
        input_bytes = 2 * n + len("Authorization: ") + len(" status=200")
        ceiling_kib = (30 * input_bytes) // 1024
        setup = (
            f"half = {n}\n"
            "text = '(' * half + 'Authorization: ' + ')' * half + ' status=200'\n"
        )
        kind, message, peak_kib, source, done = _run_child(
            "output = tors.scrub_log_text(text, ['auth_headers_strict'])",
            setup=setup,
            timeout=60.0,
        )
        _assert_alive(kind, message, done)
        assert kind == "OK", f"structural log must scrub cleanly, got {kind}: {message}"
        peak_rss.skip_unmeasurable_peak(source)
        assert peak_kib < ceiling_kib, (
            f"peak {peak_kib / 1024:.0f} MiB exceeds the input-tied ceiling "
            f"{ceiling_kib / 1024:.0f} MiB ({input_bytes / _MIB:.1f} MiB input): the "
            "bracket index allocates beyond its compact per-line representation"
        )

    def test_single_line_header_near_start_peak_ignores_trailing_prose(self) -> None:
        setup = (
            "text = '(Authorization: ) status=200 ' + 'a' * (8 * 1024 * 1024)\n"
        )
        base_kind, base_msg, base_peak_kib, base_source, base_done = _run_child(
            "output = len(text)", setup=setup, timeout=60.0
        )
        _assert_alive(base_kind, base_msg, base_done)
        assert base_kind == "OK", base_msg

        kind, message, peak_kib, source, done = _run_child(
            "output = tors.scrub_log_text(text, ['auth_headers_strict'])",
            setup=setup,
            timeout=60.0,
        )
        _assert_alive(kind, message, done)
        assert kind == "OK", f"prefix header scrub must succeed, got {kind}: {message}"
        peak_rss.skip_unmeasurable_peak(base_source)
        peak_rss.skip_unmeasurable_peak(source)
        ceiling_kib = base_peak_kib + 16 * 1024
        assert peak_kib < ceiling_kib, (
            f"peak {peak_kib / 1024:.0f} MiB exceeds baseline + 16 MiB "
            f"({ceiling_kib / 1024:.0f} MiB): a leading bracket query must index "
            "only the queried prefix, not 4x the trailing prose"
        )


# --- scrub_log_text serialized-array peak memory -----------------------------------
#
# Both structured array walks keep their parser stack explicit and bounded by
# the input bytes: a deep container stack grows linearly in depth (never as a
# call-stack recursion), and a deeply nested reentry header chain tracks its
# watermark slots in place while contracting its output.


class TestScrubLogTextSerializedArrayPeakBounded:
    def test_deep_container_stack_peak_is_tied_to_input(self) -> None:
        depth = 200_000
        input_bytes = len('{"x-api-key": ') + 2 * depth + len('"k"}')
        ceiling_kib = (30 * input_bytes) // 1024 + 64 * 1024
        setup = (
            f"depth = {depth}\n"
            "text = '{\"x-api-key\": ' + '[' * depth + '\"k\"' + ']' * depth + '}'\n"
        )
        kind, message, peak_kib, source, done = _run_child(
            "output = tors.scrub_log_text(text, ['api_key_headers']); "
            "assert output == '{\"x-api-key\": ' + '[' * depth + '\"***\"' + ']' * depth + '}'",
            setup=setup,
            timeout=60.0,
        )
        _assert_alive(kind, message, done)
        assert kind == "OK", f"deep array stack must scrub cleanly, got {kind}: {message}"
        peak_rss.skip_unmeasurable_peak(source)
        assert peak_kib < ceiling_kib, (
            f"peak {peak_kib / 1024:.0f} MiB exceeds the input-tied ceiling "
            f"{ceiling_kib / 1024:.0f} MiB ({input_bytes / _MIB:.1f} MiB input): the "
            "iterative container stack is not bounded by the input bytes"
        )

    def test_nested_reentry_flood_peak_is_tied_to_input(self) -> None:
        depth = 50_000
        unit = '{"cookie": ["a", {"cookie": ["a", '
        input_bytes = len(unit) * depth + len('""') + len(']}') * depth
        ceiling_kib = (30 * input_bytes) // 1024 + 64 * 1024
        setup = (
            f"depth = {depth}\n"
            "text = '{\"cookie\": [\"a\", {\"cookie\": [\"a\", ' * depth "
            "+ '\"\"' + ']}' * depth\n"
        )
        kind, message, peak_kib, source, done = _run_child(
            "output = tors.scrub_log_text(text, ['cookie_headers']); "
            "assert output == '{\"cookie\": [\"a\", {\"cookie\": ***'",
            setup=setup,
            timeout=60.0,
        )
        _assert_alive(kind, message, done)
        assert kind == "OK", f"nested reentry flood must scrub cleanly, got {kind}: {message}"
        peak_rss.skip_unmeasurable_peak(source)
        assert peak_kib < ceiling_kib, (
            f"peak {peak_kib / 1024:.0f} MiB exceeds the input-tied ceiling "
            f"{ceiling_kib / 1024:.0f} MiB ({input_bytes / _MIB:.1f} MiB input): the "
            "nested array watermark state is not bounded by the input bytes"
        )


# --- CompiledRedactor: pre-borrow max_input_chars guard -----------------------------
#
# A 16M-char lone-surrogate string occupies ~32 MiB as UCS-2 in CPython, while
# `borrow_str_surrogate_safe` would allocate a ~48 MiB neutralized UTF-8 string
# plus a ~128 MiB surrogate-position vector (>176 MiB total). With the cap
# checked on the Python string's codepoint length first, peak RSS stays tied
# to the baseline child's allocation.


class TestCompiledRedactorInputCapMemoryGuard:
    def test_oversized_lone_surrogate_input_refuses_before_neutralization_copy(self) -> None:
        setup = (
            "redactor = tors.CompiledRedactor([], max_input_chars=8)\n"
            "text = '\\ud800' * (16 * 1024 * 1024)\n"
        )
        base_kind, base_msg, base_peak_kib, base_source, base_done = _run_child(
            "output = len(text)", setup=setup, timeout=60.0
        )
        _assert_alive(base_kind, base_msg, base_done)
        assert base_kind == "OK", base_msg

        kind, message, peak_kib, source, done = _run_child(
            "output = redactor.scrub(text)", setup=setup, timeout=60.0
        )
        _assert_alive(kind, message, done)
        assert kind == "ValueError", (
            f"expected max_input_chars refusal, got {kind}: {message}"
        )
        assert "max_input_chars" in message, message
        peak_rss.skip_unmeasurable_peak(base_source)
        peak_rss.skip_unmeasurable_peak(source)
        ceiling_kib = base_peak_kib + 32 * 1024
        assert peak_kib < ceiling_kib, (
            f"peak {peak_kib / 1024:.0f} MiB exceeds baseline + 32 MiB "
            f"({ceiling_kib / 1024:.0f} MiB): the cap check ran after surrogate neutralization"
        )

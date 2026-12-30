"""Scaling pins for hot-path complexity bounds: one growth-ratio cell
per (surface, adversarial shape) to catch accidental superlinear
regressions.
The pattern is test_chunk_text_overlap_scaling.py's, simplified to its
two-size core: each cell times a small size n and a large one (2n or
4n) and asserts the growth ratio stays below the complexity class's
bound with a generous margin — a linear path doubles ~2.0-2.3x per
doubling on a quiet box, so the 3.0x-per-doubling gate (the parity
suite's "doubling less than triples" band) sits ~1.3x
above the measured band while any quadratic (4x per doubling) blows
straight through it. Ratios use calling-thread or process CPU time, never
absolute times or wall-clock: wall-clock pairs stayed scheduler-sensitive even
when the shorter size repeated to the longer side's span, misreading linear
pairs as 18-40x on a saturated runner against bands of ~2-4x. Calling-thread
pairs use ``min_thread_cpu_pair_ms`` (the short side repeated to the long
one's CPU span), excluding descheduling and co-tenant stalls; cells that run
work on a scoped worker thread use ``min_process_cpu_ms``.

Every shape below targets a known superlinear risk class: PEM-flood
and escape-dense scrub_pii inputs, separator-heavy chunk_hierarchical
hierarchies, traceback-shaped scrub_log_text corpora (the parity
suite's ``test_scrub_userinfo_fail_chain_stays_linear`` covers
the userinfo fail-chain; this adds the DETAIL/traceback shape), the
api_key_headers comma-OWS list floods (one growing header value, where a
per-comma lookahead to line end or a preserved-prefix walk restarted from
the value start would be quadratic in the element count), the
auth_headers_strict unknown-scheme floods (comma-OWS lists, padding-shaped
elements, direct-comma ``#auth-param`` transitions, long ``tchar`` schemes,
preserved-prefix empty commas, and the compiled ``allow_prefixes`` split of
such a list), the anchor-handoff interval-subsumption and failing multi-hop
chain floods, the quoted Cookie chain flood, the quoted/mixed strict header
lists, comma-joined quoted cookies, and serialized multi-value header arrays,
the backslash and whitespace lookahead floods, deep and wide repair_json schemas,
match-dense replace_many inputs, deeply-nested and backtick-heavy
documents HTML, the PDF page-analysis shapes (dense two-column pages,
alternating wrapped table bands, wide schedules, quarter-turned columns, and
the over-cap grid's bounded decline), the documents page-furniture,
nested-anchor link, main-content boilerplate, and transcript-structure
shapes, and the retrieval trio at their documented cost ceilings.

Every measurement cell below carries the ``timing`` marker: each one is a
CPU ratio band, a load-sensitive measurement cell by the marker's own
definition regardless of how small its two draws are -- magnitude is not a
reason to expose per-PR legs to scheduler noise.
"""

from __future__ import annotations

import ast
import json
from collections.abc import Callable, Sequence

import pytest

import tors
from loop_harness import (
    assert_bounded,
    first_clean_ratio,
    min_process_cpu_ms,
    min_thread_cpu_ms,
    min_thread_cpu_pair_ms,
)

# The growth gate per doubling: a linear path measures ~2.0-2.3x on a
# quiet box (the chunk_text pin's own post-fix band: 2.03-2.26x); 3.0x
# is ~1.3x above that band while a quadratic's 4x trips it. Shaped
# cells whose measured band runs higher carry their own gate with the
# band recorded in the docstring.
LINEAR_GATE_PER_DOUBLING = 3.0


def _assert_linear_pair(
    small,
    large,
    *,
    factor: int,
    gate: float = LINEAR_GATE_PER_DOUBLING,
    label: str,
) -> None:
    """The equal-span growth assert: ``large``'s calling-thread CPU must stay
    under ``gate`` per doubling of its size over ``small``'s, both measured over
    the same CPU span (``loop_harness.min_thread_cpu_pair_ms`` repeats the short
    side to the long one's CPU span) and judged on the first clean window over
    up to 3 (``loop_harness.first_clean_ratio``, which excuses a window set whose
    own draws swing too far to judge).

    Thread CPU excludes runner descheduling and co-tenant stalls, and the
    equal-span repeat equalises exposure to frequency shifts and per-call
    overhead, so a shared slowdown cannot turn a linear pair into a false
    superlinear reading."""

    def measure() -> list[float]:
        small_ms, large_ms = min_thread_cpu_pair_ms(small, large)
        return [small_ms, large_ms]

    def check(cpus: list[float]) -> None:
        _assert_linear_per_doubling(cpus[0], cpus[1], factor, gate)

    first_clean_ratio(measure, check, samples=3, label=label)


def _assert_linear_per_doubling(small_ms: float, large_ms: float, factor: int, gate: float) -> None:
    """The shared ratio assert: the large cost must stay under the gate
    per doubling of the input. factor is the large/small SIZE ratio."""
    import math

    doublings = math.log2(factor)
    allowed = gate**doublings
    assert large_ms < allowed * small_ms, (
        f"cost grew {small_ms:.2f}ms -> {large_ms:.2f}ms for a {factor}x input "
        f"({large_ms / small_ms:.2f}x, allowed {allowed:.1f}x at {gate:.1f}x per "
        "doubling): the path grew superlinear in the input"
    )


def _assert_process_cpu_growth(
    small: Callable[[], object],
    large: Callable[[], object],
    *,
    factor: int,
    gate: float = LINEAR_GATE_PER_DOUBLING,
    label: str,
) -> None:
    """The process-CPU growth assert for CPU-bound calls, including calls that
    run work on scoped worker threads (such as Rust's ``with_depth_headroom``).

    ``min_process_cpu_ms`` sums CPU time across every thread in this OS process
    while ignoring wall-clock sleep and descheduling, so each side captures the
    real work on worker threads and stays isolated from other OS processes.
    ``first_clean_ratio`` still guards the case where a side's own draws
    disagree past the judgeable spread."""

    def measure() -> list[float]:
        return [min_process_cpu_ms(small), min_process_cpu_ms(large)]

    def check(pair: Sequence[float]) -> None:
        _assert_linear_per_doubling(pair[0], pair[1], factor, gate)

    first_clean_ratio(measure, check, samples=3, label=label)


_MIB = 1024 * 1024


def _sized(unit: str, size_bytes: int) -> str:
    return unit * max(1, size_bytes // len(unit))


def _assert_linear_sweep(
    build,
    call,
    *,
    sizes: tuple[float, ...] = (1, 2, 4, 8),
    gate: float = LINEAR_GATE_PER_DOUBLING,
) -> None:
    """Assert ``call`` stays linear across a four-point size sweep.

    Every input is built ONCE, OUTSIDE the timer: a corpus build is a Python
    `str` allocation, so timing it would add a per-byte constant to both sides
    of every ratio and dilute the growth signal the cell exists to carry (the
    file's own convention, e.g. `_lsh_signatures`). Each adjacent pair keeps
    its own shared-CPU measurement (``min_thread_cpu_pair_ms``), so ambient
    load and frequency shifts affect both sides of every checked ratio
    together."""
    texts = [build(int(mib * _MIB)) for mib in sizes]

    def measure() -> list[float]:
        cpus: list[float] = []
        for index in range(len(texts) - 1):
            small_ms, large_ms = min_thread_cpu_pair_ms(
                lambda text=texts[index]: call(text),
                lambda text=texts[index + 1]: call(text),
            )
            cpus.extend([small_ms, large_ms])
        return cpus

    def check(cpus: list[float]) -> None:
        small, large = cpus
        _assert_linear_per_doubling(small, large, 2, gate)

    first_clean_ratio(measure, check, samples=3, label="the linear size sweep")


def test_linear_sweep_judges_each_pair_within_its_own_measurement(monkeypatch) -> None:
    """A later pair must use its own equal-span small CPU draw, not the
    previous pair's independently measured large CPU draw."""
    pairs = iter([(1.0, 2.0), (0.1, 1.0), (1.0, 2.0)] * 3)
    monkeypatch.setattr(
        f"{__name__}.min_thread_cpu_pair_ms", lambda _small, _large: next(pairs)
    )

    with pytest.raises(AssertionError, match=r"0\.10ms -> 1\.00ms.*10\.00x"):
        _assert_linear_sweep(lambda size: size, lambda _text: None)


def test_thread_cpu_linear_pair_convicts_a_quadratic_ratio(monkeypatch) -> None:
    """The thread-CPU assert convicts a quadratic growth ratio through
    ``min_thread_cpu_pair_ms``, the primitive the shared linear-growth helper
    uses."""
    pairs = iter([(1.0, 16.0)] * 3)
    monkeypatch.setattr(
        f"{__name__}.min_thread_cpu_pair_ms", lambda _small, _large: next(pairs)
    )

    with pytest.raises(AssertionError, match=r"cost grew 1\.00ms -> 16\.00ms"):
        _assert_linear_pair(
            lambda: None, lambda: None, factor=4, label="the thread-CPU growth pin"
        )


def test_process_cpu_growth_convicts_a_quadratic_ratio(monkeypatch) -> None:
    """The process-CPU assert convicts a quadratic growth ratio through
    ``min_process_cpu_ms`` (whose worker-thread capture is pinned by
    ``test_the_process_cpu_measurement_captures_worker_thread_cpu_and_ignores_sleep``
    in the timing lane)."""
    readings = iter([1.0, 16.0] * 3)
    monkeypatch.setattr(f"{__name__}.min_process_cpu_ms", lambda *_a, **_k: next(readings))

    with pytest.raises(AssertionError, match=r"cost grew 1\.00ms -> 16\.00ms"):
        _assert_process_cpu_growth(
            lambda: None, lambda: None, factor=4, label="the process-CPU growth pin"
        )


# --- decode_auto: bounded detection plus a whole-input legacy decode ---------------


class TestDecodeAutoScaling:
    @pytest.mark.timing
    def test_legacy_decode_stays_linear(self) -> None:
        """The heuristic sample is bounded, but decoding still walks and
        materializes the whole input. A repeated Windows-1252 corpus keeps
        that full tier-3 path linear rather than merely timing the UTF-8
        fast path."""
        unit = "Café société — déjà vu. ".encode("windows-1252")
        small = unit * (3 * _MIB // len(unit))
        large = small * 4
        _assert_linear_pair(
            lambda: tors.decode_auto(small),
            lambda: tors.decode_auto(large),
            factor=4,
            label="the legacy auto-decode pin",
        )


# --- chunk_hierarchical: separator-heavy custom hierarchies ------------------------
#
# The LangChain-pattern surface takes ANY caller literal list; a list of
# alphabet literals that all match dense "ab"-run text at high rates is
# the adversarial shape (repeats, overlaps, prefix chains), the one where
# per-level match rescans would show a superlinear add-on.


class TestChunkHierarchicalSeparatorScaling:
    @pytest.mark.timing
    def test_separator_heavy_lists_stay_linear(self) -> None:
        """Dense-match separators (every list entry matches most
        positions) at 10k -> 40k codepoints (4x): measured 0.2ms ->
        0.6ms, ratio 4.2 (linear; 2.05x per doubling), gate 3.0x per
        doubling. A per-window rescan of the separator list (the
        quadratic rescan shape) measures ~4x per doubling here."""
        separators = ["a", "ab", "ba", "abab", "b"]
        small_text = "ab" * 10_000
        large_text = "ab" * 40_000
        _assert_linear_pair(
            lambda: tors.chunk_hierarchical(small_text, 64, separators=separators, overlap=8),
            lambda: tors.chunk_hierarchical(large_text, 64, separators=separators, overlap=8),
            factor=4,
            label="the separator-heavy hierarchy pin",
        )


# --- chunk_markdown: cached section paths and adversarial Markdown shapes ----------


def _unclosed_fence_document(size_bytes: int) -> str:
    line = "code line with words and symbols 1234567890\n"
    return "```python\n" + line * max(1, size_bytes // len(line))


def _pathological_pipe_document(repeats: int) -> str:
    unit = "| alpha | beta \\| gamma | delta |\n| --- | :---: |\n"
    return unit * repeats


def _heading_churn_document(repeats: int) -> str:
    unit = (
        "# H1\nbody one\n## H2\nbody two\n### H3\nbody three\n"
        "#### H4\nbody four\n##### H5\nbody five\n###### H6\nbody six\n"
    )
    return unit * repeats


def _huge_gfm_table_document(rows: int) -> str:
    header = "| name | value | notes |\n| :--- | ---: | :---: |\n"
    row = "| alpha | 12345 | some cell text here |\n"
    return header + row * rows


def _giant_single_word_lines_document(size_bytes: int, lines: int = 8) -> str:
    word = "a" * max(1, size_bytes // lines)
    return "\n\n".join(word for _ in range(lines)) + "\n"


def _high_overlap_document(words: int) -> str:
    unit = "aaaa bbb ccc ddd "
    return (unit * max(1, words // 4)).strip() + "\n"


def _unicode_markdown_document(repeats: int) -> str:
    blocks = [
        f"# Séction 😀 {index}\n\n"
        "Café e\u0301clair 0\u0e33 漢字テスト! "
        "👨\u200d👩\u200d👧\u200d👦 alpha beta gamma delta. "
        "Epsilon zeta eta theta.\n\n"
        for index in range(repeats)
    ]
    return "".join(blocks)


class TestChunkMarkdownScaling:
    @pytest.mark.timing
    def test_chunk_markdown_long_ancestor_titles_stay_linear(self) -> None:
        """Building a section path must reuse ancestor title ids, not rehash
        the ancestor's full text for every child section."""

        def document(title_len: int, children: int) -> str:
            return f"# {'a' * title_len}\n" + "".join(
                f"## child {index}\nbody\n" for index in range(children)
            )

        small_text = document(8_000, 500)
        large_text = document(32_000, 2_000)
        _assert_linear_pair(
            lambda: tors.chunk_markdown(small_text, 1_000),
            lambda: tors.chunk_markdown(large_text, 1_000),
            factor=4,
            label="the long-ancestor section-path pin",
        )

    @pytest.mark.timing
    def test_chunk_markdown_unclosed_fences_stay_linear(self) -> None:
        """An unclosed fence runs through EOF as one atomic block: the fence
        state machine scans its body once. Measured 4 -> 16 MiB: 1.1 -> 4.3ms
        (ratio 4.0); a per-line rescan or backtracking shows up as a superlinear
        ratio."""
        small_text = _unclosed_fence_document(4 * _MIB)
        large_text = _unclosed_fence_document(16 * _MIB)
        _assert_linear_pair(
            lambda: tors.chunk_markdown(small_text, 200),
            lambda: tors.chunk_markdown(large_text, 200),
            factor=4,
            label="the unclosed-fence pin",
        )

    @pytest.mark.timing
    def test_chunk_markdown_pathological_pipes_stay_linear(self) -> None:
        """Escaped pipes in header rows that fail the delimiter column match:
        the table recognizer rejects each candidate without backtracking.
        Measured 10k -> 40k pairs: 5.0 -> 24.1ms (ratio 4.8)."""
        small_text = _pathological_pipe_document(10_000)
        large_text = _pathological_pipe_document(40_000)
        _assert_linear_pair(
            lambda: tors.chunk_markdown(small_text, 400),
            lambda: tors.chunk_markdown(large_text, 400),
            factor=4,
            label="the pathological-pipe pin",
        )

    @pytest.mark.timing
    def test_chunk_markdown_h1_to_h6_heading_churn_stays_linear(self) -> None:
        """Repeated H1 through H6 transitions push and pop the heading stack on
        every block. Measured 2,500 -> 10,000 groups: 3.9 -> 17.9ms (ratio
        4.6)."""
        small_text = _heading_churn_document(2_500)
        large_text = _heading_churn_document(10_000)
        _assert_linear_pair(
            lambda: tors.chunk_markdown(small_text, 200),
            lambda: tors.chunk_markdown(large_text, 200),
            factor=4,
            label="the heading-churn pin",
        )

    @pytest.mark.timing
    def test_chunk_markdown_huge_gfm_tables_stay_linear(self) -> None:
        """One GFM table with hundreds of thousands of body rows stays one
        atomic block and scans linearly. Measured 100k -> 400k rows: 1.3 ->
        5.3ms (ratio 4.1)."""
        small_text = _huge_gfm_table_document(100_000)
        large_text = _huge_gfm_table_document(400_000)
        _assert_linear_pair(
            lambda: tors.chunk_markdown(small_text, 500),
            lambda: tors.chunk_markdown(large_text, 500),
            factor=4,
            label="the huge-table pin",
        )

    @pytest.mark.timing
    def test_chunk_markdown_giant_single_word_lines_stay_linear(self) -> None:
        """A document of giant single-word lines under a small budget forces
        grapheme hard cuts inside prose blocks whose length grows with the
        input. Measured 1 -> 4 MiB: 4.1 -> 17.7ms (ratio 4.3)."""
        small_text = _giant_single_word_lines_document(1 * _MIB)
        large_text = _giant_single_word_lines_document(4 * _MIB)
        _assert_linear_pair(
            lambda: tors.chunk_markdown(small_text, 64),
            lambda: tors.chunk_markdown(large_text, 64),
            factor=4,
            label="the giant single-word line pin",
        )

    @pytest.mark.timing
    def test_chunk_markdown_high_overlap_stays_linear(self) -> None:
        """``overlap = max_chars - 1`` on one prose block: overlap snapping and
        chunk packing must reuse the block's segmentation rather than rescanning
        the block per chunk. Varied word lengths keep the maximum-overlap snap
        active instead of letting every transition decline it."""
        small_text = _high_overlap_document(20_000)
        large_text = _high_overlap_document(80_000)
        max_chars = 8
        chunks = tors.chunk_markdown(small_text, max_chars, overlap=max_chars - 1)
        assert any(
            later["start"] < earlier["end"]
            for earlier, later in zip(chunks, chunks[1:], strict=False)
        ), "the scaling corpus must exercise overlap snapping"
        _assert_linear_pair(
            lambda: tors.chunk_markdown(small_text, max_chars, overlap=max_chars - 1),
            lambda: tors.chunk_markdown(large_text, max_chars, overlap=max_chars - 1),
            factor=4,
            label="the high-overlap pin",
        )

    @pytest.mark.timing
    def test_chunk_markdown_unicode_with_overlap_stays_linear(self) -> None:
        """Non-ASCII Markdown with combining marks, Thai, CJK, astral emoji,
        and overlap: exercises the non-ASCII line walk, grapheme index,
        sentence/word segmentation, and direct codepoint offsets."""
        small_text = _unicode_markdown_document(1_500)
        large_text = _unicode_markdown_document(6_000)
        max_chars = 16
        overlap = 6
        chunks = tors.chunk_markdown(small_text, max_chars, overlap=overlap)
        assert any(
            later["start"] < earlier["end"]
            for earlier, later in zip(chunks, chunks[1:], strict=False)
        ), "the Unicode scaling corpus must exercise overlap snapping"
        assert all(
            0 <= chunk["start"] < chunk["end"] <= len(small_text)
            for chunk in chunks
        ), "returned offsets must stay within Python codepoint bounds"
        _assert_linear_pair(
            lambda: tors.chunk_markdown(small_text, max_chars, overlap=overlap),
            lambda: tors.chunk_markdown(large_text, max_chars, overlap=overlap),
            factor=4,
            label="the Unicode overlap pin",
        )


# --- scrub_pii: PEM flood + escape-dense text --------------------------------------
#
# PEM flood shape: every header a different algorithm word (the
# attacker's choice that defeated the memo), no verifying END. Fixed
# (index-by-words); the pin holds the line.


def _pem_flood(n: int) -> str:
    begins = "".join(f"-----BEGIN K{i} PRIVATE KEY-----\n" for i in range(n))
    ends = "".join(f"-----END L{i} PRIVATE KEY-----\n" for i in range(n))
    return begins + ends


class TestScrubPiiFloodScaling:
    @pytest.mark.timing
    def test_pem_flood_stays_linear(self) -> None:
        """"25k -> 100k headers (4x, ~3MB text): measured 17.8ms -> 68.8ms,
        ratio 3.9 (linear; ~1.97x per doubling), gate 3.0x per doubling.
        The pre-fix cubic measured 8x the input -> a few hundred x the
        time (~4.7x per doubling of the header count at these sizes)."""
        small_text = _pem_flood(25_000)
        large_text = _pem_flood(100_000)
        _assert_linear_pair(
            lambda: tors.scrub_pii(small_text),
            lambda: tors.scrub_pii(large_text),
            factor=4,
            label="the PEM-flood pin",
        )

    @pytest.mark.timing
    def test_escape_dense_text_stays_linear(self) -> None:
        """\\uXXXX-escaped prose with keys sprinkled every 97 units — the
        escape-boundary shape the rule must answer per position. 25k ->
        100k escapes (4x): measured 3.0ms -> 12.5ms, ratio 4.1 (linear;
        ~2.03x per doubling), gate 3.0x per doubling."""
        def shape(n: int) -> str:
            pieces = []
            for i in range(n):
                pieces.append("\\u%04x" % (0x41 + (i % 26)))
                if i % 97 == 0:
                    pieces.append("sk-abcdefghijklmnopqrstuvwx")
            return "".join(pieces)

        small_text = shape(25_000)
        large_text = shape(100_000)
        _assert_linear_pair(
            lambda: tors.scrub_pii(small_text),
            lambda: tors.scrub_pii(large_text),
            factor=4,
            label="the escape-dense text pin",
        )


# --- scrub_secrets: octal-escape near-miss -----------------------------------------
#
# The legacy-hex lane asks the shared escape gate about every digit. The
# octal arm must not re-walk the whole preceding run at each position.


class TestScrubSecretsEscapeScaling:
    @pytest.mark.timing
    def test_octal_near_miss_run_stays_linear(self) -> None:
        small_text = "\\" + "1" * 10_000
        large_text = "\\" + "1" * 40_000
        _assert_linear_pair(
            lambda: tors.scrub_secrets(small_text),
            lambda: tors.scrub_secrets(large_text),
            factor=4,
            label="the octal near-miss run pin",
        )

    @pytest.mark.timing
    @pytest.mark.parametrize("surface", ["secrets", "pii"])
    @pytest.mark.parametrize(
        "unit",
        ["pat.", "SG.", "whsec_.", "github_pat_."],
        ids=["pat", "SG", "whsec", "github_pat"],
    )
    def test_vendor_prefix_floods_stay_linear(self, surface: str, unit: str) -> None:
        # The dot forces every prefixed candidate to fail its tail;
        # without it the underscore-bearing heads form one long match.
        small_text = unit * 5_000
        large_text = unit * 20_000

        def scrub(text: str) -> str:
            if surface == "secrets":
                return tors.scrub_secrets(text, "all")
            return tors.scrub_pii(text, ["api_keys"])

        _assert_linear_pair(
            lambda: scrub(small_text),
            lambda: scrub(large_text),
            factor=4,
            label=f"the {surface} {unit!r} prefix flood pin",
        )

    @pytest.mark.timing
    @pytest.mark.parametrize(
        ("unit", "rules"),
        [("AccountKey=", "all"), ("whsec_+", ["aws_access_key"])],
        ids=["keys-only-azure", "disabled-webhook"],
    )
    def test_unselected_table_grammars_do_not_rescan_the_suffix(
        self, unit: str, rules: str | list[str]
    ) -> None:
        """A grammar the secret surface does not select must not walk at all.

        These tails admit a later clean anchor (`=`/`+` is outside the shared
        glue class), so matching-then-discarding each candidate rescans every
        suffix instead of spending one disjoint run.
        """
        small_text = unit * 1_000
        large_text = unit * 4_000

        _assert_linear_pair(
            lambda: tors.scrub_secrets(small_text, rules),
            lambda: tors.scrub_secrets(large_text, rules),
            factor=4,
            label=f"the unselected {unit!r} grammar pin",
        )

    @pytest.mark.timing
    def test_truncated_pem_flood_stays_linear(self) -> None:
        small_text = "-----BEGIN PRIVATE KEY-----\n" * 2_000
        large_text = "-----BEGIN PRIVATE KEY-----\n" * 8_000
        rules = ["pem_key", "pem_key_truncated"]

        _assert_linear_pair(
            lambda: tors.scrub_secrets(small_text, rules),
            lambda: tors.scrub_secrets(large_text, rules),
            factor=4,
            label="the truncated-PEM flood pin",
        )


# --- scrub_secrets / scrub_pii: hyphen left-boundary near-miss floods ---------------
#
# A literal `'-'` before a head opens the hyphen boundary, which is exactly
# where a failed candidate can walk too far: the shapes below flood it.


class TestKeyHyphenLeftBoundaryScaling:
    @pytest.mark.timing
    @pytest.mark.parametrize("surface", ["secrets", "pii"])
    @pytest.mark.parametrize(
        "unit",
        [
            # `-Bearer` never enters the JWT segment grammar (that lane is
            # `Clean`-only) and `hf_`'s tail fails within 19 bytes: a
            # hyphen-dense near-miss flood.
            "-Bearer eyJ-hf_" + "a" * 19,
            # The over-width `KeyTail::Split` first segment: `SG.`'s `Shared`
            # run reaches `first_width + 1 = 23` bytes and is cut there, so
            # the bounded truncation path is the one this flood exercises.
            "-SG." + "a" * 40,
        ],
        ids=["bearer-hyphen-hf", "hyphen-sg-split"],
    )
    def test_hyphen_left_boundary_near_miss_floods_stay_linear(
        self, surface: str, unit: str
    ) -> None:
        """Hyphen-preceded near-miss floods stay linear across a size sweep.

        A coarse linear-flood guard (not an isolated proof of any one gate):
        the `-SG.` unit drives `KeyTail::Split`'s bounded `first_width + 1`
        truncation at every unit, and the mixed `-Bearer` / `-hf_` flood
        exercises hyphen-dense rescanning.
        """

        def scrub(text: str) -> str:
            if surface == "secrets":
                return tors.scrub_secrets(text, "all")
            return tors.scrub_pii(text, ["api_keys"])

        _assert_linear_sweep(
            lambda size: _sized(unit, size),
            scrub,
            sizes=(0.5, 1, 2, 4),
        )


# --- scrub_log_text: traceback-shaped corpora --------------------------------------
#
# The parity suite's `test_scrub_userinfo_fail_chain_stays_linear`
# covers the userinfo fail-chain; this cell pins the OTHER corpus shape the
# chain's DETAIL rule walks: repr-flattened traceback frames, one
# DSN-bearing exception per unit.


def _traceback_corpus(n: int) -> str:
    frames = []
    for i in range(n):
        frames.append(f'  File "/app/pkg/mod{i % 50}.py", line {i}, in handler{i % 7}')
        frames.append(
            f"    raise ValueError('db dsn postgres://admin:sekret{i}"
            f"@db-{i % 3}.internal/main failed')\\nDETAIL:  op={i} trace=traceback\\n"
        )
    return "".join(frames)


class TestScrubLogTextTracebackScaling:
    @pytest.mark.timing
    def test_traceback_shaped_corpus_stays_linear(self) -> None:
        """12k -> 48k frame pairs (4x, ~2.6MB): measured 3.7ms -> 18.3ms,
        ratio 5.0 — ~2.24x per doubling, mildly above the clean-2.0 band
        (the chain's per-line regex work plus O(matches) output
        marshalling), so this cell carries its own 2.5x-per-doubling
        gate. The quadratic relapse (~4x per doubling) trips it."""
        small_text = _traceback_corpus(12_000)
        large_text = _traceback_corpus(48_000)
        _assert_linear_pair(
            lambda: tors.scrub_log_text(small_text),
            lambda: tors.scrub_log_text(large_text),
            factor=4,
            gate=2.5,
            label="the traceback-shaped corpus pin",
        )


def _extended_credential_corpus(n: int) -> str:
    rows = []
    for i in range(n):
        rows.append(
            f"key=s3cret{i}&token=t{i} "
            f"Authorization: Bearer tok{i}abcdef123456 "
            f"Proxy-Authorization: Basic dXNlcjpwYXNzMTIzNDU2{i} "
            f"https://token{i}@h{i % 3}.internal/p\n"
        )
    return "".join(rows)


def _strict_credential_corpus(n: int) -> str:
    rows = []
    for i in range(n):
        rows.append(
            f"Authorization: opaque_tok{i} "
            f"x-api-key: sk-live-{i}abcdef "
            f"Bearer SECRETTOKENVALUE{i} "
            f"note: unrelated text{i}\n"
        )
    return "".join(rows)


class TestScrubLogTextExtendedRulesScaling:
    @pytest.mark.timing
    def test_the_three_new_grammars_stay_linear_together(self) -> None:
        """The three opt-in grammars in one pass over 12k -> 48k planted rows
        (4x): every scanner is a single forward walk with a monotonic cursor,
        so the pair must stay inside the shared growth gate. A rescan-per-
        candidate regression in the delimiter-driven auth walk, or an
        authority scan restarted per `://`, trips it."""
        small_text = _extended_credential_corpus(12_000)
        large_text = _extended_credential_corpus(48_000)
        rules = [
            "uri_query_creds_bare",
            "auth_headers_extended",
            "uri_userinfo_passwordless",
        ]
        # Pin the masked output on `small_text` before timing so a silent
        # no-match regression cannot pass the linear-growth gate.
        expected_first_row = (
            "key=***&token=*** "
            "Authorization: Bearer *** "
            "Proxy-Authorization: Basic *** "
            "https://***@h0.internal/p"
        )
        for selected in (rules, "all"):
            scrubbed = tors.scrub_log_text(small_text, selected)
            assert scrubbed != small_text
            assert scrubbed.splitlines()[0] == expected_first_row
            assert "s3cret0" not in scrubbed
        _assert_linear_pair(
            lambda: tors.scrub_log_text(small_text, rules),
            lambda: tors.scrub_log_text(large_text, rules),
            factor=4,
            label="the extended-rule corpus pin",
        )
        # The full preset runs the same three grammars in the chain's own
        # slots, so its growth must stay linear too.
        _assert_linear_pair(
            lambda: tors.scrub_log_text(small_text, "all"),
            lambda: tors.scrub_log_text(large_text, "all"),
            factor=4,
            label="the extended-rule all-preset pin",
        )

    @pytest.mark.timing
    def test_the_strict_header_and_api_key_grammars_stay_linear(self) -> None:
        """The three new opt-in grammars over 12k -> 48k planted rows (4x).
        `auth_headers_strict` and `api_key_headers` share the delimiter walk
        and must charge a rejected candidate only its own bytes; the strict
        bare value scan is one forward walk. A rescan-to-line-end per
        candidate, or a nested directory of re-scans, trips the pair gate."""
        small_text = _strict_credential_corpus(12_000)
        large_text = _strict_credential_corpus(48_000)
        expected_first_row = "Authorization: *** x-api-key: ***"
        assert (
            tors.scrub_log_text(small_text.splitlines()[0], ["bare_bearer_strict"])
            == "Authorization: opaque_tok0 x-api-key: sk-live-0abcdef "
            "Bearer *** note: unrelated text0"
        )
        for rules, label in (
            (
                ["auth_headers_strict", "api_key_headers", "bare_bearer_strict"],
                "the strict-rule corpus pin",
            ),
            ("all", "the strict-rule all-preset pin"),
        ):
            # Pin the masked output before timing so a silent no-match change
            # cannot pass the pair gate on an unexercised path.
            scrubbed = tors.scrub_log_text(small_text, rules)
            assert scrubbed != small_text
            assert scrubbed.splitlines()[0] == expected_first_row
            assert "opaque_tok0" not in scrubbed
            assert "sk-live-0abcdef" not in scrubbed
            assert "SECRETTOKENVALUE0" not in scrubbed
            _assert_linear_pair(
                lambda selected=rules: tors.scrub_log_text(small_text, selected),
                lambda selected=rules: tors.scrub_log_text(large_text, selected),
                factor=4,
                label=label,
            )

    @pytest.mark.timing
    def test_single_line_prefix_header_with_trailing_prose_stays_linear(self) -> None:
        """An auth header near offset 0 with 1 MiB -> 4 MiB of trailing prose
        on the same line scales linearly without quadratic index rebuilds (the
        prefix-bounded allocation proof lives in tests/redaction_alloc_scaling.rs)."""
        prefix = "(Authorization: ) status=200 "
        small_text = prefix + "a" * (1 << 20)
        large_text = prefix + "a" * (4 << 20)
        assert tors.scrub_log_text(small_text, ["auth_headers_strict"]) == small_text
        _assert_linear_pair(
            lambda: tors.scrub_log_text(small_text, ["auth_headers_strict"]),
            lambda: tors.scrub_log_text(large_text, ["auth_headers_strict"]),
            factor=4,
            label="the single-line prefix-bracket trailing-prose pin",
        )

    @pytest.mark.timing
    def test_a_rejected_api_key_name_stays_linear(self) -> None:
        """A name rejected by the left boundary (`my_api_key:`) is the cheap
        path: each candidate must cost its own bytes, never a rescan of the
        rest of the line."""
        small_text = "my_api_key: " * 4_000
        large_text = "my_api_key: " * 16_000
        # Prove the corpus exercises the left-boundary rejection path rather
        # than masking any header candidate.
        assert tors.scrub_log_text(small_text, ["api_key_headers"]) == small_text
        _assert_linear_pair(
            lambda: tors.scrub_log_text(small_text, ["api_key_headers"]),
            lambda: tors.scrub_log_text(large_text, ["api_key_headers"]),
            factor=4,
            label="the rejected api-key-name pin",
        )

    @pytest.mark.timing
    def test_a_rejected_header_prefix_stays_linear(self) -> None:
        """A header name repeated with an empty value exercises the rejection
        path: every `Authorization= &` candidate must cost its own bytes rather
        than rescanning the rest of the line (8k -> 32k empty fields, 4x)."""
        small_text = "Authorization= &" * 8_000
        large_text = "Authorization= &" * 32_000
        for rules, label in (
            (["auth_headers_extended"], "the rejected-header-prefix pin"),
            (["auth_headers_strict"], "the rejected-header-prefix strict pin"),
        ):
            # Prove the corpus really exercises rejection rather than letting
            # one accepted prefix hide a rescan-free timing pass.
            assert tors.scrub_log_text(small_text, rules) == small_text
            _assert_linear_pair(
                lambda selected=rules: tors.scrub_log_text(small_text, selected),
                lambda selected=rules: tors.scrub_log_text(large_text, selected),
                factor=4,
                label=label,
            )

    @pytest.mark.timing
    def test_strict_single_line_floods_stay_linear(self) -> None:
        """Single-line adversarial floods for `auth_headers_strict` and
        `bare_bearer_strict`: accepted-span header floods, unknown-scheme
        `#auth-param` list floods, and repeated nested `Bearer Bearer` spans
        must each visit every byte once without quadratic rescanning."""
        auth_small = "Authorization: tok " * 8_000
        auth_large = "Authorization: tok " * 32_000
        assert (
            tors.scrub_log_text(auth_small, ["auth_headers_strict"])
            == ("Authorization: *** " * 8_000).rstrip()
        )
        _assert_linear_pair(
            lambda: tors.scrub_log_text(auth_small, ["auth_headers_strict"]),
            lambda: tors.scrub_log_text(auth_large, ["auth_headers_strict"]),
            factor=4,
            label="the strict single-line Authorization flood pin",
        )

        # Back-to-back strict anchors without values must preserve every anchor
        # in linear time instead of overwriting alternating headers.
        anchor_small = "Authorization: " * 8_000
        anchor_large = "Authorization: " * 32_000
        assert (
            tors.scrub_log_text(anchor_small, ["auth_headers_strict"])
            == anchor_small
        )
        _assert_linear_pair(
            lambda: tors.scrub_log_text(anchor_small, ["auth_headers_strict"]),
            lambda: tors.scrub_log_text(anchor_large, ["auth_headers_strict"]),
            factor=4,
            label="the strict single-line back-to-back Authorization anchor flood pin",
        )

        # `;` separates the flattened headers so every chunk stays a
        # non-query `=` frame whose unknown-scheme auth-param list is inside
        # the mask; after `&` the frame is a URI-query field, whose bare value
        # intentionally stops at the whitespace after `Signature`.
        param_small = 'Authorization=Signature id="a&b",mac="sec";' * 4_000
        param_large = 'Authorization=Signature id="a&b",mac="sec";' * 16_000
        assert (
            tors.scrub_log_text(param_small, ["auth_headers_strict"])
            == "Authorization=***;" * 4_000
        )
        _assert_linear_pair(
            lambda: tors.scrub_log_text(param_small, ["auth_headers_strict"]),
            lambda: tors.scrub_log_text(param_large, ["auth_headers_strict"]),
            factor=4,
            label="the strict single-line unknown-scheme auth-param flood pin",
        )

        bearer_small = "Bearer Bearer 1234567890 " * 8_000
        bearer_large = "Bearer Bearer 1234567890 " * 32_000
        assert (
            tors.scrub_log_text(bearer_small, ["bare_bearer_strict"])
            == "Bearer Bearer *** " * 8_000
        )
        _assert_linear_pair(
            lambda: tors.scrub_log_text(bearer_small, ["bare_bearer_strict"]),
            lambda: tors.scrub_log_text(bearer_large, ["bare_bearer_strict"]),
            factor=4,
            label="the bare_bearer_strict single-line nested flood pin",
        )

        # A nested known-scheme run resolves to one credential, so every word
        # after the outer scheme masks behind a single `***`; the monotonic
        # cursor visits each scheme word once.
        nested_small = "Authorization: " + "Bearer " * 4_000
        nested_large = "Authorization: " + "Bearer " * 16_000
        assert (
            tors.scrub_log_text(nested_small, ["auth_headers_strict"])
            == "Authorization: Bearer *** "
        )
        _assert_linear_pair(
            lambda: tors.scrub_log_text(nested_small, ["auth_headers_strict"]),
            lambda: tors.scrub_log_text(nested_large, ["auth_headers_strict"]),
            factor=4,
            label="the strict single-line nested known-scheme flood pin",
        )

        # A malformed quoted value followed by a closer run scans the run once,
        # not once per closer while looking for glued credential content.
        quoted_small = 'Authorization: Bearer "' + ")" * 4_000 + "secret"
        quoted_large = 'Authorization: Bearer "' + ")" * 16_000 + "secret"
        assert (
            tors.scrub_log_text(quoted_small, ["auth_headers_strict"])
            == "Authorization: Bearer ***"
        )
        _assert_linear_pair(
            lambda: tors.scrub_log_text(quoted_small, ["auth_headers_strict"]),
            lambda: tors.scrub_log_text(quoted_large, ["auth_headers_strict"]),
            factor=4,
            label="the strict malformed-quote closer-run flood pin",
        )

    @pytest.mark.timing
    def test_closed_ambiguous_escaped_frame_candidates_resolve_linear(self) -> None:
        """Newline-separated and single-line closed ambiguous escaped-frame
        candidates each resolve independently; 4,000 -> 16,000 candidates must
        grow linearly (~4x) instead of walking the suffix again per candidate
        (~16x). The exact per-candidate output is pinned before the timing
        pair."""
        newline_unit = 'body="{\\"Authorization\\": \\"tok1234567890123 \\"}"\n'
        single_line_unit = 'body="{\\"Authorization\\": \\"tok1234567890123 \\"}"'
        for rules, newline_expected, single_line_expected, label in (
            (
                ["auth_headers_extended"],
                'body="{\\"Authorization\\": \\"*** \\"}"\n',
                'body="{\\"Authorization\\": \\"*** \\"}"',
                "the ambiguous escaped-frame extended-lane pin",
            ),
            (
                "all",
                'body="{\\"Authorization\\": \\"***\\"}"\n',
                'body="{\\"Authorization\\": \\"***\\"}"',
                "the ambiguous escaped-frame all-preset pin",
            ),
        ):
            _assert_exact_then_linear(
                lambda count, unit=newline_unit: unit * count,
                lambda count, expected_unit=newline_expected: expected_unit * count,
                rules,
                small=4_000,
                large=16_000,
                label=label,
            )
            _assert_exact_then_linear(
                lambda count, unit=single_line_unit: unit * count,
                lambda count, expected_unit=single_line_expected: (
                    expected_unit * count
                ),
                rules,
                small=4_000,
                large=16_000,
                label=f"{label} (single line)",
            )

    @pytest.mark.timing
    def test_non_strict_unknown_scheme_status_tail_flood_stays_linear(self) -> None:
        """Clean and blocked unknown-scheme status diagnostics under the
        non-strict lanes stay linear. A clean `:: 200` chain preserves every
        status, while a `:: 200` tail followed by live credential material
        masks the whole suffix and records its blocked suffix watermark;
        2,000 -> 8,000 statuses (4x) must not rescan that suffix per status."""
        for rules in (["auth_headers"], ["auth_headers_extended"]):
            _assert_exact_then_linear(
                lambda count: "Authorization: CustomScheme tok123 :: 200"
                + " :: 200" * count,
                lambda count: (
                    "Authorization: CustomScheme *** :: 200" + " :: 200" * count
                ),
                rules,
                small=2_000,
                large=8_000,
                label=(
                    "the non-strict unknown-scheme clean status-tail flood pin "
                    f"({rules[0]})"
                ),
            )
            _assert_exact_then_linear(
                lambda count: "Authorization: CustomScheme tok123 :: 200 "
                "Bearer SECRETMARK42"
                + " :: 200" * count,
                lambda _count: "Authorization: CustomScheme ***",
                rules,
                small=2_000,
                large=8_000,
                label=(
                    "the non-strict unknown-scheme blocked status-tail flood pin "
                    f"({rules[0]})"
                ),
            )


# --- scrub_log_text: bare_bearer punctuation-delimiter floods -----------------------
#
# Each candidate is one forward walk with a monotonic cursor. The accepted
# floods mask every row; the rejected ones (a colon inside token material, a
# reserved `key:` anchor) cost only their own bytes. A right-boundary test that
# looked ahead to the end of the line per candidate, or a reserved-anchor check
# that walked the rest of the line, would grow quadratically and trip the 4x
# pair.

_BARE_BEARER_DELIMITER_SMALL = 8_000
_BARE_BEARER_DELIMITER_LARGE = 4 * _BARE_BEARER_DELIMITER_SMALL


class TestBareBearerDelimiterScaling:
    @pytest.mark.timing
    def test_accepted_punctuation_delimiters_stay_linear(self) -> None:
        """One physical line of punctuation-terminated rows, 8k -> 32k
        tokens (4x): each row masks whole, so the pair measures the
        boundary-and-guard walk rather than an early exit."""
        _assert_exact_then_linear(
            lambda count: "Bearer abc123secret: " * count,
            lambda count: "Bearer ***: " * count,
            ["bare_bearer"],
            small=_BARE_BEARER_DELIMITER_SMALL,
            large=_BARE_BEARER_DELIMITER_LARGE,
            label="the colon-terminated bare-Bearer flood pin",
        )
        _assert_exact_then_linear(
            lambda count: "Bearer abc123secret! " * count,
            lambda count: "Bearer ***! " * count,
            ["bare_bearer_strict"],
            small=_BARE_BEARER_DELIMITER_SMALL,
            large=_BARE_BEARER_DELIMITER_LARGE,
            label="the bang-terminated bare-Bearer strict flood pin",
        )

    @pytest.mark.timing
    def test_rejected_colon_candidates_stay_linear(self) -> None:
        """The same row count with candidates the narrowed colon rule rejects:
        a colon inside token material and a reserved `key:` anchor. Neither may
        rescan the line per candidate, and both stay byte-for-byte identity."""
        _assert_exact_then_linear(
            lambda count: "Bearer a:b " * count,
            lambda count: "Bearer a:b " * count,
            ["bare_bearer"],
            small=_BARE_BEARER_DELIMITER_SMALL,
            large=_BARE_BEARER_DELIMITER_LARGE,
            label="the token-colon rejection flood pin",
        )
        _assert_exact_then_linear(
            lambda count: "Bearer x-api-key: " * count,
            lambda count: "Bearer x-api-key: " * count,
            ["bare_bearer_strict"],
            small=_BARE_BEARER_DELIMITER_SMALL,
            large=_BARE_BEARER_DELIMITER_LARGE,
            label="the reserved colon-anchor flood pin",
        )


# --- scrub_log_text: api_key_headers comma-OWS list floods --------------------------
#
# The list classifier walks one header value's comma-separated elements, so the
# adversarial input is a SINGLE line whose element count grows with the size:
# a per-comma lookahead to the end of the line, or a preserved-prefix traversal
# restarted from the value start on every empty element, costs O(elements) for
# every element and trips the 4x pair. Many short rows would hide that class,
# because the work inside one row stays bounded however the cursor regresses.

_API_KEY_LIST_RULES = ["api_key_headers"]
_API_KEY_LIST_SMALL_ELEMENTS = 80_000
_API_KEY_LIST_LARGE_ELEMENTS = 4 * _API_KEY_LIST_SMALL_ELEMENTS


def _assert_exact_then_linear(
    build: Callable[[int], str],
    expected: Callable[[int], str],
    rules: str | list[str] | None,
    *,
    small: int,
    large: int,
    label: str,
) -> None:
    """Pin the exact scrub output at both sizes, then the growth ratio.

    ``build`` and ``expected`` take the flood's growth parameter: an element
    count for a list flood, a byte count for a single-token flood. The
    exact-output pins run before the timing check, so a regression that
    changes the mask fails on the expected text."""
    small_text = build(small)
    large_text = build(large)
    assert tors.scrub_log_text(small_text, rules) == expected(small)
    assert tors.scrub_log_text(large_text, rules) == expected(large)
    _assert_linear_pair(
        lambda: tors.scrub_log_text(small_text, rules),
        lambda: tors.scrub_log_text(large_text, rules),
        factor=large // small,
        label=label,
    )


def _assert_exact_then_linear_steps(
    build: Callable[[int], str],
    expected: Callable[[int], str],
    rules: str | list[str],
    *,
    small: int,
    label: str,
) -> None:
    """Pin the exact scrub output at ``N``, ``2N``, and ``4N``, then assert
    linear growth across both doublings in one shared-CPU measurement.

    Two adjacent equal-span pairs judged together guard the whole sweep: the
    first doubling catches an early superlinear knee and the second catches a
    later one. Each pair repeats its shorter side to the longer side's CPU span
    so ambient load and frequency shifts affect both sides together (the file's
    shared convention).
    """
    sizes = (small, 2 * small, 4 * small)
    texts = [build(count) for count in sizes]
    for count, text in zip(sizes, texts, strict=True):
        out = tors.scrub_log_text(text, rules)
        assert out == expected(count)
        assert tors.scrub_log_text(out, rules) == out

    def measure() -> list[float]:
        cpus: list[float] = []
        for index in range(len(texts) - 1):
            small_ms, large_ms = min_thread_cpu_pair_ms(
                lambda text=texts[index]: tors.scrub_log_text(text, rules),
                lambda text=texts[index + 1]: tors.scrub_log_text(text, rules),
            )
            cpus.extend([small_ms, large_ms])
        return cpus

    def check(pair: Sequence[float]) -> None:
        _assert_linear_per_doubling(pair[0], pair[1], 2, LINEAR_GATE_PER_DOUBLING)

    first_clean_ratio(measure, check, samples=3, label=label)


def _assert_api_key_list_exact_then_linear(
    build: Callable[[int], str],
    expected: Callable[[int], str],
    *,
    label: str,
) -> None:
    """The api-key list floods' shared selection and element counts."""
    _assert_exact_then_linear(
        build,
        expected,
        _API_KEY_LIST_RULES,
        small=_API_KEY_LIST_SMALL_ELEMENTS,
        large=_API_KEY_LIST_LARGE_ELEMENTS,
        label=label,
    )


class TestApiKeyHeaderListScaling:
    @pytest.mark.timing
    def test_a_comma_ows_list_flood_stays_linear(self) -> None:
        """An ordinary `, ` list flood, 80k -> 320k elements (4x): measured
        1.2ms -> 4.9ms, ratio 4.0 (2.0x per doubling, inside the shared 3.0x
        gate). Each comma is classified once from where the cursor already
        sits; a classification that looked ahead to the end of the line per
        comma measures ~4x per doubling and trips the gate."""
        _assert_api_key_list_exact_then_linear(
            lambda count: "x-api-key: " + ", ".join(["k1"] * count),
            lambda _count: "x-api-key: ***",
            label="the comma-OWS list flood pin",
        )

    @pytest.mark.timing
    def test_an_empty_element_and_compact_comma_flood_stays_linear(self) -> None:
        """A mixed `, ,, ` separator flood, 80k -> 320k elements (4x): measured
        2.4ms -> 9.7ms, ratio 4.0 (2.0x per doubling). The compact comma keeps
        its fail-closed rule and the OWS comma continues past the empty
        element, both on the same forward walk. One classifier call per comma,
        so the pair stays inside the shared growth gate; a rescan of the
        remaining list per empty element trips it."""
        _assert_api_key_list_exact_then_linear(
            lambda count: "x-api-key: " + ", ,, ".join(["k1"] * count),
            lambda _count: "x-api-key: ***",
            label="the empty-element and compact-comma list flood pin",
        )

    @pytest.mark.timing
    def test_a_preserved_prefix_and_empty_element_flood_stays_linear(self) -> None:
        """A redacted prefix followed by 80k -> 320k empty elements (4x):
        measured 1.3ms -> 5.2ms, ratio 4.0 (2.0x per doubling). The
        preserved-prefix traversal advances one empty element at a time to the
        unredacted suffix, so the pair grows with the element count instead of
        rescanning from the value start. Restarting that traversal per empty
        element is quadratic in one line and trips the shared gate."""
        _assert_api_key_list_exact_then_linear(
            lambda count: "x-api-key: ***" + ", " * count + "k2",
            lambda count: "x-api-key: ***" + ", " * count + "***",
            label="the preserved-prefix and empty-element list flood pin",
        )

    @pytest.mark.timing
    def test_a_padding_shaped_element_flood_stays_linear(self) -> None:
        """Alternating `foo=` and `YWJjZGVm==` elements, 80k -> 320k (4x):
        measured 3.6ms -> 14.0ms, ratio 3.9 (2.0x per doubling). Every candidate
        fails the logfmt-field test because its value is empty or starts with
        the padding `=`, so all of it stays credential material. The field test
        walks only its own element; one that walked to the end of the line per
        candidate trips the shared gate."""
        _assert_api_key_list_exact_then_linear(
            lambda count: "x-api-key: k1, "
            + ", ".join(
                "YWJjZGVm==" if index % 2 else "foo=" for index in range(count)
            ),
            lambda _count: "x-api-key: ***",
            label="the padding-shaped list element flood pin",
        )

    @pytest.mark.timing
    def test_a_compiled_prefix_allowlist_list_flood_stays_linear(self) -> None:
        """A compiled `log:api_key_headers` prefix-allowlist split flood,
        20k -> 80k elements (4x). Alternating prefix-exempt and non-exempt
        elements exercise the nested split walk and per-element allowlist check
        in one forward pass; a quadratic rescan per comma trips the gate."""
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.builtin(
                    "keys",
                    "log:api_key_headers",
                    allow_prefixes=["public-"],
                )
            ]
        )

        def build(count: int) -> str:
            return (
                "x-api-key: public-0, "
                + ", ".join(
                    "public-a" if index % 2 == 0 else "secret-b"
                    for index in range(count)
                )
                + " request_id=abc"
            )

        def expected(count: int) -> str:
            return (
                "x-api-key: public-0, "
                + ", ".join(
                    "public-a" if index % 2 == 0 else "***"
                    for index in range(count)
                )
                + " request_id=abc"
            )

        small_count = 20_000
        large_count = 4 * small_count
        small_text = build(small_count)
        large_text = build(large_count)
        assert redactor.scrub(small_text) == expected(small_count)
        assert redactor.scrub(large_text) == expected(large_count)
        _assert_linear_pair(
            lambda: redactor.scrub(small_text),
            lambda: redactor.scrub(large_text),
            factor=4,
            label="the compiled api-key prefix-allowlist list flood pin",
        )

    @pytest.mark.timing
    def test_an_even_backslash_query_value_flood_stays_linear(self) -> None:
        """Even escape runs do not rescan their prefix at every pair."""
        _assert_exact_then_linear(
            lambda count: "?api_key=tok" + "\\" * count + '"',
            lambda _count: '?api_key=***"',
            ["api_key_headers"],
            small=2_000,
            large=8_000,
            label="the URI-query even-backslash flood pin",
        )

    @pytest.mark.timing
    def test_a_malformed_serialized_query_sibling_flood_stays_linear(self) -> None:
        """Rejected serialized sibling candidates do not rescan the whole tail."""
        unit = r'\\\",\\\"k\\\":{\\\"x\\\":\\\"v\\\"}'
        _assert_exact_then_linear(
            lambda count: "?api_key=tok" + unit * count + r'\\\",oops',
            lambda _count: "?api_key=***",
            ["api_key_headers"],
            small=1_000,
            large=4_000,
            label="the malformed serialized query sibling flood pin",
        )

    @pytest.mark.timing
    def test_a_mixed_quote_escaped_key_flood_stays_linear(self) -> None:
        """16k -> 64k mixed-quote escaped-key units (160k -> 640k chars, 4x).

        An unescaped quote inside an escaped following-key value must fail
        without scanning to EOL and memoize per-line quote lookahead across
        repeated quotes; an EOL rescan per quote grows ~16x on 4x input and
        trips the shared gate."""
        unit = '","k":\\"x"'
        _assert_exact_then_linear(
            lambda count: "x-api-key: k," + unit * count,
            lambda _count: 'x-api-key: ***"',
            _API_KEY_LIST_RULES,
            small=16_000,
            large=64_000,
            label="the api-key mixed-quote escaped-key flood pin",
        )

    @pytest.mark.timing
    def test_a_long_query_value_flood_stays_linear(self) -> None:
        """A growing bare all-`'a'` URI-query value (N -> 2N -> 4N) scans its
        value to the terminating boundary once per byte rather than
        rescanning the remaining value at every byte."""
        _assert_exact_then_linear_steps(
            lambda count: "https://x/v1?api_key=" + "a" * count,
            lambda _count: "https://x/v1?api_key=***",
            _API_KEY_LIST_RULES,
            small=10_000,
            label="the URI-query long value flood pin",
        )

    @pytest.mark.timing
    def test_repeated_query_parameters_stay_linear(self) -> None:
        """A repeated `?api_key=` query parameter chain (N -> 2N -> 4N) keeps
        each parameter's value scan bounded to its own extent."""
        _assert_exact_then_linear_steps(
            lambda count: "?api_key=a" + "&api_key=a" * count,
            lambda count: "?api_key=***" + "&api_key=***" * count,
            _API_KEY_LIST_RULES,
            small=2_000,
            label="the repeated query parameter flood pin",
        )

    @pytest.mark.timing
    def test_cross_stage_owner_claim_mapping_stays_bounded(self) -> None:
        """Mapping many earlier-stage owner claims through their own edits stays
        subquadratic, matching the documented O(N log N) sort/partition factor."""
        small_count = 1_000
        large_count = 4 * small_count
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.builtin(
                    "keys",
                    "log:api_key_headers",
                    allow_prefixes=["public-"],
                    stage=0,
                ),
                tors.Rule.builtin("query", "log:uri_query_creds_extended", stage=1),
            ],
            max_spans=large_count + 1,
        )

        def build(count: int) -> str:
            return "?api_key=a" + "&api_key=a" * count

        def expected(count: int) -> str:
            return "?api_key=***" + "&api_key=***" * count

        small_text = build(small_count)
        large_text = build(large_count)
        assert redactor.scrub(small_text) == expected(small_count)
        assert redactor.scrub(large_text) == expected(large_count)
        _assert_process_cpu_growth(
            lambda: redactor.scrub(small_text),
            lambda: redactor.scrub(large_text),
            factor=4,
            gate=2.5,
            label="the cross-stage owner claim mapping pin",
        )

    @pytest.mark.timing
    @pytest.mark.parametrize(
        ("unit", "suffix"),
        [
            ('","a":"b', '"'),
            (r'\",\"a\":\"b', r'\"'),
        ],
        ids=["unescaped-quote-comma", "escaped-quote-comma"],
    )
    def test_conninfo_quote_comma_flood_stays_linear(
        self, unit: str, suffix: str
    ) -> None:
        """Repeated quote/comma JSON-like content inside an unquoted conninfo
        value under `uri_query_creds_extended` stays linear in both
        `scrub_log_text` and `CompiledRedactor`."""
        small = 400
        large = 1_600
        small_text = '{"u":"?password=x' + unit * small + suffix
        large_text = '{"u":"?password=x' + unit * large + suffix
        rules = ["uri_query_creds_extended"]
        redactor = tors.CompiledRedactor(
            [tors.Rule.builtin("q", "log:uri_query_creds_extended")]
        )

        for text in (small_text, large_text):
            direct = tors.scrub_log_text(text, rules)
            compiled = redactor.scrub(text)
            assert direct == '{"u":"?password=***'
            assert compiled == direct
            assert tors.scrub_log_text(direct, rules) == direct

        _assert_linear_pair(
            lambda: tors.scrub_log_text(small_text, rules),
            lambda: tors.scrub_log_text(large_text, rules),
            factor=4,
            label="the conninfo quote/comma flood pin (direct)",
        )
        _assert_linear_pair(
            lambda: redactor.scrub(small_text),
            lambda: redactor.scrub(large_text),
            factor=4,
            label="the conninfo quote/comma flood pin (compiled)",
        )

    @pytest.mark.timing
    def test_conninfo_flat_fields_after_deep_nesting_stay_linear(self) -> None:
        """Closed deep siblings must not make every later lookup walk their ancestry."""

        def build(count: int) -> str:
            nested = '{"a":' * count + "0" + "}" * count
            fields = ",".join(f'"u{index}":"?password=x"' for index in range(count))
            return f'{{"nested":{nested},{fields}}}'

        small_text = build(100)
        large_text = build(400)
        rules = ["uri_query_creds_extended"]
        for text in (small_text, large_text):
            out = tors.scrub_log_text(text, rules)
            assert "password=x" not in out
            assert json.loads(out) == json.loads(text.replace("password=x", "password=***"))
            assert tors.scrub_log_text(out, rules) == out

        _assert_process_cpu_growth(
            lambda: tors.scrub_log_text(small_text, rules),
            lambda: tors.scrub_log_text(large_text, rules),
            factor=4,
            label="the conninfo flat fields after deep nesting pin",
        )

    @pytest.mark.timing
    def test_alternating_serialized_conninfo_arities_stay_linear(self) -> None:
        """Alternating serializer depths must not rebuild the whole line per value."""

        def build(count: int) -> str:
            members = []
            for index in range(count):
                value = (
                    json.dumps(json.dumps({"v": "?password=x"}, separators=(",", ":")))
                    if index % 2
                    else '"?password=x"'
                )
                members.append(f'"u{index}":{value}')
            return "{" + ",".join(members) + "}"

        small_text = build(50)
        large_text = build(200)
        rules = ["uri_query_creds_extended"]
        redactor = tors.CompiledRedactor(
            [tors.Rule.builtin("q", "log:uri_query_creds_extended")]
        )
        for text in (small_text, large_text):
            expected = text.replace("password=x", "password=***")
            direct = tors.scrub_log_text(text, rules)
            assert direct == expected
            assert json.loads(direct) == json.loads(expected)
            assert redactor.scrub(text) == direct
            assert tors.scrub_log_text(direct, rules) == direct

        _assert_process_cpu_growth(
            lambda: tors.scrub_log_text(small_text, rules),
            lambda: tors.scrub_log_text(large_text, rules),
            factor=4,
            label="the alternating serialized conninfo arity pin",
        )

    @pytest.mark.timing
    def test_distinct_serialized_conninfo_arities_stay_linear(self) -> None:
        """Two times the distinct arities (4x bytes) build a bounded view set."""

        def build(count: int) -> str:
            return '{"u":"?password=x' + "".join(
                "\\" * arity + '",' for arity in range(1, 2 * count, 2)
            )

        small_text = build(200)
        large_text = build(400)
        rules = ["uri_query_creds_extended"]
        redactor = tors.CompiledRedactor(
            [tors.Rule.builtin("query", "log:uri_query_creds_extended")]
        )
        for text in (small_text, large_text):
            direct = tors.scrub_log_text(text, rules)
            assert direct == '{"u":"?password=***'
            assert redactor.scrub(text) == direct
            assert tors.scrub_log_text(direct, rules) == direct

        _assert_process_cpu_growth(
            lambda: tors.scrub_log_text(small_text, rules),
            lambda: tors.scrub_log_text(large_text, rules),
            factor=2,
            gate=4.0,
            label="the distinct serialized conninfo arity pin",
        )

    @pytest.mark.timing
    def test_conninfo_array_of_objects_stays_linear(self) -> None:
        """Repeated objects in a JSON array must memoize interior closer boundaries."""

        def build(count: int) -> str:
            return (
                "["
                + ",".join('{"url":"https://x?password=x"}' for _ in range(count))
                + "]"
            )

        small_text = build(300)
        large_text = build(1_200)
        rules = ["uri_query_creds_extended"]
        redactor = tors.CompiledRedactor(
            [tors.Rule.builtin("q", "log:uri_query_creds_extended")]
        )
        for text in (small_text, large_text):
            expected = text.replace("password=x", "password=***")
            direct = tors.scrub_log_text(text, rules)
            assert direct == expected
            assert json.loads(direct) == json.loads(expected)
            assert redactor.scrub(text) == direct
            assert tors.scrub_log_text(direct, rules) == direct

        _assert_process_cpu_growth(
            lambda: tors.scrub_log_text(small_text, rules),
            lambda: tors.scrub_log_text(large_text, rules),
            factor=4,
            label="the conninfo array-of-objects pin",
        )

    @pytest.mark.timing
    def test_conninfo_pretty_json_member_records_stay_linear(self) -> None:
        """Many pretty-printed JSON members must not rescan each member line."""

        def build(count: int) -> str:
            members = [
                f'  "u{index}": "https://x?password=x"' for index in range(count)
            ]
            return "{\n" + ",\n".join(members) + "\n}"

        small_text = build(200)
        large_text = build(800)
        rules = ["uri_query_creds_extended"]
        for text in (small_text, large_text):
            out = tors.scrub_log_text(text, rules)
            assert "password=x" not in out
            assert json.loads(out) == json.loads(text.replace("password=x", "password=***"))
            assert tors.scrub_log_text(out, rules) == out

        _assert_process_cpu_growth(
            lambda: tors.scrub_log_text(small_text, rules),
            lambda: tors.scrub_log_text(large_text, rules),
            factor=4,
            label="the conninfo pretty JSON member record pin",
        )

    @pytest.mark.timing
    def test_conninfo_multiline_close_siblings_stay_linear(self) -> None:
        """Nested close-led records must memoize their validated sibling tails."""

        def build(count: int) -> str:
            siblings = ", ".join(
                f'"u{index}": "https://x?password=x"' for index in range(count)
            )
            return (
                '{\n  "outer": {\n    "msg": "https://x?password=x"}, '
                + siblings
                + "} tail"
            )

        small_text = build(200)
        large_text = build(800)
        rules = ["uri_query_creds_extended"]
        for text in (small_text, large_text):
            out = tors.scrub_log_text(text, rules)
            decoded, end = json.JSONDecoder().raw_decode(out)
            assert out[end:] == " tail"
            expected = text.replace("password=x", "password=***").removesuffix(" tail")
            assert decoded == json.loads(expected)
            assert "password=x" not in out
            assert tors.scrub_log_text(out, rules) == out

        _assert_process_cpu_growth(
            lambda: tors.scrub_log_text(small_text, rules),
            lambda: tors.scrub_log_text(large_text, rules),
            factor=4,
            label="the conninfo multiline close sibling pin",
        )

    @pytest.mark.timing
    def test_conninfo_repr_record_members_stay_linear(self) -> None:
        """Credential members in one serialized record must not rescan its tail."""

        def build(count: int) -> str:
            return repr(
                json.dumps([f"https://x?password=value{index}" for index in range(count)])
            )

        small_text = build(100)
        large_text = build(400)
        rules = ["uri_query_creds_extended"]
        for count, text in ((100, small_text), (400, large_text)):
            out = tors.scrub_log_text(text, rules)
            decoded = json.loads(ast.literal_eval(out))
            assert decoded == ["https://x?password=***"] * count
            assert tors.scrub_log_text(out, rules) == out

        _assert_process_cpu_growth(
            lambda: tors.scrub_log_text(small_text, rules),
            lambda: tors.scrub_log_text(large_text, rules),
            factor=4,
            label="the conninfo repr record member pin",
        )

    @pytest.mark.timing
    def test_conninfo_repr_records_on_one_line_stay_linear(self) -> None:
        """Many small repr records on one line must stay linear."""

        def build(count: int) -> str:
            return " ".join(repr(json.dumps("https://x?password=x")) for _ in range(count))

        small_text = build(200)
        large_text = build(800)
        rules = ["uri_query_creds_extended"]
        for text in (small_text, large_text):
            expected = text.replace("password=x", "password=***")
            out = tors.scrub_log_text(text, rules)
            assert out == expected
            assert tors.scrub_log_text(out, rules) == out

        _assert_process_cpu_growth(
            lambda: tors.scrub_log_text(small_text, rules),
            lambda: tors.scrub_log_text(large_text, rules),
            factor=4,
            label="the conninfo repr record one-line pin",
        )

    @pytest.mark.timing
    @pytest.mark.parametrize("shape", ["arrays", "objects"])
    def test_conninfo_nested_container_credentials_stay_linear(self, shape: str) -> None:
        """Nested JSON containers carrying a credential at each level must stay linear."""

        def build(levels: int) -> str:
            text = '"leaf"'
            for index in range(levels):
                if shape == "arrays":
                    text = f'["https://x?password=SECRET{index}", ' + text + "]"
                else:
                    text = f'{{"msg": "https://x?password=SECRET{index}", "child": ' + text + "}"
            return text

        small_text = build(80)
        large_text = build(320)
        rules = ["uri_query_creds_extended"]
        for levels, text in ((80, small_text), (320, large_text)):
            out = tors.scrub_log_text(text, rules)
            assert "password=SECRET" not in out
            expected = '"leaf"'
            for _ in range(levels):
                if shape == "arrays":
                    expected = '["https://x?password=***", ' + expected + "]"
                else:
                    expected = '{"msg": "https://x?password=***", "child": ' + expected + "}"
            assert out == expected
            assert json.loads(out) == json.loads(expected)
            assert tors.scrub_log_text(out, rules) == out

        _assert_process_cpu_growth(
            lambda: tors.scrub_log_text(small_text, rules),
            lambda: tors.scrub_log_text(large_text, rules),
            factor=4,
            label=f"the conninfo nested {shape} credential pin",
        )


class TestAuthHeadersStrictListScaling:
    @pytest.mark.timing
    def test_a_desynced_quote_flood_stays_linear(self) -> None:
        """5k -> 20k desynchronized escaped-quote elements (4x).

        A failed escaped frame must resume at its raw quote without reading the
        malformed region again. The exact outputs pin the fallback's masking
        while the equal-span ratio catches a rescan of the remaining list per
        escaped quote.
        """
        prefix = "Authorization: CustomScheme public-"
        unit = '\\"",'

        def build(count: int) -> str:
            return prefix + unit * count + "x, secret-b"

        def expected(count: int) -> str:
            # The escaped quotes pair into atomic quoted list elements, so
            # each two units collapse into one masked element.
            return prefix + unit + "***" + ",***" * (count // 2 - 1)

        small_count = 5_000
        large_count = 4 * small_count
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.builtin(
                    "auth",
                    "log:auth_headers_strict",
                    allow_prefixes=["CustomScheme public-"],
                )
            ],
            max_spans=large_count + 2,
        )
        small_text = build(small_count)
        large_text = build(large_count)
        assert redactor.scrub(small_text) == expected(small_count)
        assert redactor.scrub(large_text) == expected(large_count)
        _assert_linear_pair(
            lambda: redactor.scrub(small_text),
            lambda: redactor.scrub(large_text),
            factor=4,
            label="the strict-auth desynced-quote list flood pin",
        )

    @pytest.mark.timing
    def test_an_even_backslash_quote_flood_stays_linear(self) -> None:
        """5k -> 20k unclosed escaped-quote elements with even backslash runs.

        An unclosed frame must not rescan the remaining list when the splitter
        steps past its opening marker. The exact outputs pin masking while the
        equal-span ratio catches a repeated line-end scan per element.
        """
        prefix = "Authorization: CustomScheme public-"
        unit = '\\\\",'

        def build(count: int) -> str:
            return prefix + unit * count + "x, secret-b"

        def expected(count: int) -> str:
            # Even backslash runs are atomic quoted list elements, so each
            # two units collapse into one masked element.
            return prefix + unit + "***" + ",***" * (count // 2 - 1)

        small_count = 5_000
        large_count = 4 * small_count
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.builtin(
                    "auth",
                    "log:auth_headers_strict",
                    allow_prefixes=["CustomScheme public-"],
                )
            ],
            max_spans=large_count + 2,
        )
        small_text = build(small_count)
        large_text = build(large_count)
        assert redactor.scrub(small_text) == expected(small_count)
        assert redactor.scrub(large_text) == expected(large_count)
        _assert_linear_pair(
            lambda: redactor.scrub(small_text),
            lambda: redactor.scrub(large_text),
            factor=4,
            label="the strict-auth even-backslash quote list flood pin",
        )

    @pytest.mark.timing
    def test_a_compiled_prefix_allowlist_unknown_scheme_flood_stays_linear(self) -> None:
        """A compiled `log:auth_headers_strict` prefix-allowlist split over an
        unknown-scheme list, 20k -> 80k masked elements (4x). After the leading
        exempt element the splitter and the per-element allowlist check run in
        one forward pass, and the list still stops at the trailing logfmt
        field; a quadratic rescan per comma trips the gate."""
        prefix = "Authorization: CustomScheme public-a, "

        def build(count: int) -> str:
            return prefix + ", ".join(["secret-b"] * count) + " request_id=abc"

        def expected(count: int) -> str:
            return prefix + ", ".join(["***"] * count) + " request_id=abc"

        small_count = 20_000
        large_count = 4 * small_count
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.builtin(
                    "auth",
                    "log:auth_headers_strict",
                    allow_prefixes=["CustomScheme public-"],
                )
            ],
            max_spans=large_count + 2,
        )
        small_text = build(small_count)
        large_text = build(large_count)
        assert redactor.scrub(small_text) == expected(small_count)
        assert redactor.scrub(large_text) == expected(large_count)
        _assert_linear_pair(
            lambda: redactor.scrub(small_text),
            lambda: redactor.scrub(large_text),
            factor=4,
            label="the compiled strict-auth prefix-allowlist list flood pin",
        )

    @pytest.mark.timing
    def test_log_all_exempt_list_fallback_stays_linear(self) -> None:
        """Repeated strict-list exemptions must not scan all earlier companion
        spans or exempt regions again for each fallback."""
        small_count = 10_000
        large_count = 4 * small_count
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.builtin(
                    "auth",
                    "log:all",
                    allow_prefixes=["CustomScheme public-"],
                )
            ],
            max_spans=large_count + 2,
        )
        small_text = "Authorization: CustomScheme public-a, secret-b\n" * small_count
        large_text = "Authorization: CustomScheme public-a, secret-b\n" * large_count
        small_expected = "Authorization: CustomScheme public-a, ***\n" * small_count
        large_expected = "Authorization: CustomScheme public-a, ***\n" * large_count
        assert redactor.scrub(small_text) == small_expected
        assert redactor.scrub(large_text) == large_expected

        _assert_linear_pair(
            lambda: redactor.scrub(small_text),
            lambda: redactor.scrub(large_text),
            factor=4,
            label="the all-lane exempt-list companion fallback pin",
        )

    @pytest.mark.timing
    def test_a_mixed_quote_escaped_key_flood_stays_linear(self) -> None:
        """16k -> 64k mixed-quote escaped-key units (160k -> 640k chars, 4x).

        Mirrors the api-key flood under `auth_headers_strict`: an unescaped
        quote inside an escaped following-key value must fail immediately
        without scanning to EOL."""
        unit = '","k":\\"x"'
        _assert_exact_then_linear(
            lambda count: "Authorization: CustomScheme k," + unit * count,
            lambda _count: 'Authorization: ***"',
            ["auth_headers_strict"],
            small=16_000,
            large=64_000,
            label="the strict-auth mixed-quote escaped-key flood pin",
        )

    @pytest.mark.timing
    def test_redacted_scheme_tail_chains_stay_linear(self) -> None:
        """A chain of redacted schemes is classified once, not once per suffix."""
        small_count = 100
        large_count = 4 * small_count

        def build(count: int) -> str:
            return (
                "Authorization: Bearer abc, "
                + "Bearer ***, " * count
                + "retrying"
            )

        def expected(count: int) -> str:
            return (
                "Authorization: Bearer ***, "
                + "Bearer ***, " * count
                + "retrying"
            )

        small_text = build(small_count)
        large_text = build(large_count)
        for text, wanted in (
            (small_text, expected(small_count)),
            (large_text, expected(large_count)),
        ):
            for rules in (["auth_headers_strict"], "all"):
                out = tors.scrub_log_text(text, rules)
                assert out == wanted
                assert tors.scrub_log_text(out, rules) == out

        _assert_process_cpu_growth(
            lambda: tors.scrub_log_text(small_text, ["auth_headers_strict"]),
            lambda: tors.scrub_log_text(large_text, ["auth_headers_strict"]),
            factor=4,
            gate=2.5,
            label="the redacted scheme tail chain pin",
        )

    @pytest.mark.timing
    def test_redacted_scheme_tail_chains_with_prose_stay_linear(self) -> None:
        """Benign prose between redacted schemes must not nest suffix scans."""
        small_count = 100
        large_count = 4 * small_count

        def build(count: int) -> str:
            return (
                "Authorization: Bearer abc, "
                + "Bearer *** retrying " * count
                + "done"
            )

        def expected(count: int) -> str:
            return (
                "Authorization: Bearer ***, "
                + "Bearer *** retrying " * count
                + "done"
            )

        small_text = build(small_count)
        large_text = build(large_count)
        for text, wanted in (
            (small_text, expected(small_count)),
            (large_text, expected(large_count)),
        ):
            out = tors.scrub_log_text(text, ["auth_headers_strict"])
            assert out == wanted
            assert tors.scrub_log_text(out, ["auth_headers_strict"]) == out
        _assert_process_cpu_growth(
            lambda: tors.scrub_log_text(small_text, ["auth_headers_strict"]),
            lambda: tors.scrub_log_text(large_text, ["auth_headers_strict"]),
            factor=4,
            gate=2.5,
            label="the prose-separated redacted scheme tail chain pin",
        )

    @pytest.mark.timing
    def test_rejected_nested_sibling_lookahead_stays_linear(self) -> None:
        """Plausible numeric siblings before one malformed member must not
        make each nested wrapper quote rescan the entire remaining object."""

        def build(count: int) -> str:
            raw = 'curl -H "Authorization: "Zq9SecretMarker""'
            members = ", ".join(f'"k{index}": 200' for index in range(count))
            text = '{"hdr": ' + json.dumps(raw) + ", " + members + ", extra_secret}"
            for _ in range(2):
                text = json.dumps({"hdr": text, "safe": "visible"})
            return text

        small_text = build(250)
        large_text = build(1_000)
        for text in (small_text, large_text):
            out = tors.scrub_log_text(text, ["auth_headers_strict"])
            assert "Zq9SecretMarker" not in out
            assert "extra_secret" not in out
            assert json.loads(out)["safe"] == "visible"

        _assert_linear_pair(
            lambda: tors.scrub_log_text(small_text, ["auth_headers_strict"]),
            lambda: tors.scrub_log_text(large_text, ["auth_headers_strict"]),
            factor=4,
            label="the rejected nested sibling lookahead pin",
        )

    @pytest.mark.timing
    def test_an_owner_declined_cookie_anchor_flood_stays_linear(self) -> None:
        """10k -> 40k owner-declined `Cookie: plainsecret ` units (4x).

        Every rejected `Cookie:` anchor fails closed on its own non-pair token
        without scanning ahead into later elements."""
        _assert_exact_then_linear(
            lambda count: "Authorization: " + "Cookie: plainsecret " * count + "tok",
            lambda _count: "Authorization: ***",
            ["auth_headers_strict"],
            small=10_000,
            large=40_000,
            label="the strict-auth owner-declined cookie anchor flood pin",
        )

    @pytest.mark.timing
    def test_an_owner_declined_oauth_anchor_flood_stays_linear(self) -> None:
        """10k -> 40k owner-declined `access_token=, ` units (4x).

        Each empty OAuth anchor fails in O(1) and masks with the surrounding
        unknown-scheme list."""
        _assert_exact_then_linear(
            lambda count: "Authorization: " + "access_token=, " * count + "tok",
            lambda _count: "Authorization: ***",
            ["auth_headers_strict"],
            small=10_000,
            large=40_000,
            label="the strict-auth owner-declined oauth anchor flood pin",
        )

    @pytest.mark.timing
    def test_a_malformed_pem_anchor_flood_stays_linear(self) -> None:
        """10k -> 40k malformed `-----BEGIN FAKE ` prefixes (4x).

        Each malformed PEM prefix fails closed at its own bounded header check
        without rescanning the rest of the line."""
        _assert_exact_then_linear(
            lambda count: "Authorization: " + "-----BEGIN FAKE " * count + "tok",
            lambda _count: "Authorization: ***",
            ["auth_headers_strict"],
            small=10_000,
            large=40_000,
            label="the strict-auth malformed PEM anchor flood pin",
        )

    @pytest.mark.timing
    def test_a_long_query_value_flood_stays_linear(self) -> None:
        """A growing URI-query `authorization` value (N -> 2N -> 4N) stays a
        single forward strict-value walk."""
        _assert_exact_then_linear_steps(
            lambda count: "https://x/v1?authorization=" + "a" * count,
            lambda _count: "https://x/v1?authorization=***",
            ["auth_headers_strict"],
            small=10_000,
            label="the strict-auth URI-query long value flood pin",
        )

    @pytest.mark.timing
    def test_repeated_query_parameters_stay_linear(self) -> None:
        """Repeated `?authorization=` query parameters (N -> 2N -> 4N) each
        charge only their own value extent."""
        _assert_exact_then_linear_steps(
            lambda count: "?authorization=a" + "&authorization=a" * count,
            lambda count: "?authorization=***" + "&authorization=***" * count,
            ["auth_headers_strict"],
            small=2_000,
            label="the strict-auth repeated query parameter flood pin",
        )


# --- scrub_log_text: auth_headers_strict unknown-scheme floods ----------------------
#
# The same single-line discipline as the api-key list floods above: one header
# whose length grows with the size, so a per-element lookahead to the end of the
# record, or a preserved-prefix traversal restarted from the value start, costs
# O(elements) per element and trips the 4x pair. Many short rows would hide that
# class, because the work inside one row stays bounded however the cursor
# regresses.

_STRICT_AUTH_RULES = ["auth_headers_strict"]
_STRICT_AUTH_SMALL_ELEMENTS = 40_000
_STRICT_AUTH_LARGE_ELEMENTS = 4 * _STRICT_AUTH_SMALL_ELEMENTS


class TestAuthHeadersStrictFloodScaling:
    @pytest.mark.timing
    def test_strict_clean_structural_tail_does_not_rescan_from_every_byte(self) -> None:
        _assert_exact_then_linear(
            lambda count: "Authorization: Bearer abcdef123456" + "&:" * count,
            lambda _count: "Authorization: Bearer ***",
            _STRICT_AUTH_RULES,
            small=10_000,
            large=40_000,
            label="the strict clean structural-tail rescan pin",
        )

    @pytest.mark.timing
    def test_legacy_default_clean_structural_tail_does_not_rescan_from_every_byte(
        self,
    ) -> None:
        _assert_exact_then_linear(
            lambda count: "Authorization: Bearer abcdef123456" + "&:" * count,
            lambda _count: "Authorization: Bearer ***",
            ["auth_headers"],
            small=10_000,
            large=40_000,
            label="the legacy-default clean structural-tail rescan pin",
        )

    @pytest.mark.timing
    @pytest.mark.parametrize(
        ("prefix", "unit", "expected", "rules"),
        [
            (
                "Authorization: Bearer abc",
                "&;",
                "Authorization: Bearer ***;",
                _STRICT_AUTH_RULES,
            ),
            (
                "Authorization: Bearer abc",
                "&;",
                "Authorization: Bearer ***;",
                "all",
            ),
            (
                "Authorization: abc",
                " ;",
                "Authorization: ***;",
                _STRICT_AUTH_RULES,
            ),
            (
                "Authorization: abc",
                " :",
                "Authorization: ***",
                _STRICT_AUTH_RULES,
            ),
            (
                "x-api-key: abc",
                ' "a"',
                "x-api-key: ***",
                ["api_key_headers"],
            ),
            (
                "x-api-key: abc",
                ' ""',
                "x-api-key: ***",
                ["api_key_headers"],
            ),
            (
                "Authorization: CustomScheme abc",
                "&:",
                "Authorization: ***",
                _STRICT_AUTH_RULES,
            ),
        ],
        ids=[
            "strict-amp-semi",
            "all-amp-semi",
            "strict-space-semi",
            "strict-space-colon",
            "api-key-space-quoted",
            "api-key-space-empty-quoted",
            "unknown-scheme-amp-colon",
        ],
    )
    def test_clean_tail_and_unknown_scheme_separator_floods_stay_linear(
        self,
        prefix: str,
        unit: str,
        expected: str,
        rules: str | list[str],
    ) -> None:
        _assert_exact_then_linear(
            lambda count: prefix + unit * count,
            lambda _count: expected,
            rules,
            small=10_000,
            large=40_000,
            label=f"the clean-tail/unknown-scheme separator flood pin ({unit!r})",
        )

    @pytest.mark.timing
    def test_adjacent_empty_bearer_frames_do_not_rescan_each_suffix(self) -> None:
        """8k -> 32k adjacent empty quoted Bearer frames after one masked
        credential stay linear; quadratic memo insertion or per-frame suffix
        rescans trip the 4x pair."""
        _assert_exact_then_linear(
            lambda count: "Authorization: Bearer secret123456 "
            + "'Authorization: Bearer " * count,
            lambda count: "Authorization: Bearer *** "
            + "'Authorization: Bearer " * count,
            ["auth_headers"],
            small=8_000,
            large=32_000,
            label="the adjacent-empty-header chain rescan pin",
        )

    @pytest.mark.timing
    def test_an_unknown_scheme_comma_ows_flood_stays_linear(self) -> None:
        """`Authorization: CustomScheme k1, k2, ...` over 40k -> 160k elements
        (4x). The unknown-scheme resolver crosses each comma once, so the pair
        stays inside the shared gate; a per-comma lookahead to the record end,
        or a resolver restarted at the value start, trips it."""
        _assert_exact_then_linear(
            lambda count: "Authorization: CustomScheme "
            + ", ".join(f"k{index}" for index in range(count)),
            lambda _count: "Authorization: ***",
            _STRICT_AUTH_RULES,
            small=_STRICT_AUTH_SMALL_ELEMENTS,
            large=_STRICT_AUTH_LARGE_ELEMENTS,
            label="the unknown-scheme comma-OWS flood pin",
        )

    @pytest.mark.timing
    def test_a_padding_shaped_element_flood_stays_linear(self) -> None:
        """Alternating `foo=` and `YWJjZGVm==` elements after an unknown
        scheme, 40k -> 160k (4x). Neither shape is a non-empty field, so both
        stay credential material. The padding-vs-field classification reads
        only its own element; one that walked to the record end per candidate
        trips the gate."""
        _assert_exact_then_linear(
            lambda count: "Authorization: CustomScheme "
            + ", ".join(
                "foo=" if index % 2 == 0 else "YWJjZGVm=="
                for index in range(count)
            ),
            lambda _count: "Authorization: ***",
            _STRICT_AUTH_RULES,
            small=_STRICT_AUTH_SMALL_ELEMENTS,
            large=_STRICT_AUTH_LARGE_ELEMENTS,
            label="the unknown-scheme padding-shaped element flood pin",
        )

    @pytest.mark.timing
    def test_a_direct_comma_auth_param_flood_stays_linear(self) -> None:
        """`Authorization: CustomScheme k1, k2=v2, ...` over 40k -> 160k direct
        comma `#auth-param` transitions (4x). The first comma hands the rest
        of the list to the param scanner, which crosses each later comma once,
        so the pair grows with the element count; a param scan restarted from
        the value start per comma trips the gate."""
        _assert_exact_then_linear(
            lambda count: "Authorization: CustomScheme k1, "
            + ", ".join(f"k{index}=v{index}" for index in range(count)),
            lambda _count: "Authorization: ***",
            _STRICT_AUTH_RULES,
            small=_STRICT_AUTH_SMALL_ELEMENTS,
            large=_STRICT_AUTH_LARGE_ELEMENTS,
            label="the unknown-scheme direct-comma auth-param flood pin",
        )

    @pytest.mark.timing
    def test_a_long_tchar_scheme_stays_linear(self) -> None:
        """One header whose RFC 9110 `tchar` scheme run grows 500k -> 2M bytes
        (4x). Alternating `a!` bytes exercise both the ordinary scheme walk
        and the inline anchor guard at every non-word byte. Each guard check
        is bounded, so the pair grows with the run; a guard that rescanned the
        anchor window from the scheme start per byte is quadratic and trips
        the gate."""
        _assert_exact_then_linear(
            lambda size: "Authorization: " + "a!" * (size // 2) + " k1",
            lambda _size: "Authorization: ***",
            _STRICT_AUTH_RULES,
            small=500_000,
            large=2_000_000,
            label="the long tchar scheme flood pin",
        )

    @pytest.mark.timing
    def test_a_preserved_prefix_empty_comma_flood_stays_linear(self) -> None:
        """A redacted prefix followed by 40k -> 160k empty elements (4x). The
        preserved-prefix walk advances one empty element at a time to the
        unredacted suffix, so the pair grows with the element count;
        restarting the walk from the value start per empty element is
        quadratic and trips the gate."""
        _assert_exact_then_linear(
            lambda count: "Authorization: ***" + ", " * count + "k2",
            lambda count: "Authorization: ***" + ", " * count + "***",
            _STRICT_AUTH_RULES,
            small=_STRICT_AUTH_SMALL_ELEMENTS,
            large=_STRICT_AUTH_LARGE_ELEMENTS,
            label="the strict-auth preserved-prefix empty-comma flood pin",
        )

    @pytest.mark.timing
    def test_deep_matched_container_nesting_stays_linear(self) -> None:
        """N matched openers before one strict auth header and N matched
        closers as its value grow N -> 2N -> 4N. The bracket index builds once
        per scan and each closer query is O(1), so the pair grows with the
        nesting depth."""
        _assert_exact_then_linear_steps(
            lambda count: "(" * count + "Authorization: " + ")" * count + " status=200",
            lambda count: "(" * count
            + "Authorization: "
            + ")" * count
            + " status=200",
            _STRICT_AUTH_RULES,
            small=10_000,
            label="the deep matched container nesting pin",
        )

    @pytest.mark.timing
    def test_prefix_closer_mismatch_flood_stays_linear(self) -> None:
        """N openers followed by N mismatched closers and an orphan-closer
        auth value grow N -> 2N -> 4N. Mismatch handling reads only the stack
        top, so an O(1) check per closer keeps the pair linear."""
        _assert_exact_then_linear_steps(
            lambda count: "(" * count
            + "]" * count
            + " Authorization: ) mac=TOPSECRET123",
            lambda count: "(" * count
            + "]" * count
            + " Authorization: ***",
            _STRICT_AUTH_RULES,
            small=10_000,
            label="the prefix closer mismatch flood pin",
        )

    @pytest.mark.timing
    def test_leading_ampersand_run_stays_linear(self) -> None:
        """One strict auth header whose leading ampersand run grows
        N -> 2N -> 4N before a credential parameter. The separator grammar
        consumes each ampersand once and fails closed without a per-prefix
        rescan."""
        _assert_exact_then_linear_steps(
            lambda count: "Authorization: " + "&" * count + "mac=TOPSECRET123",
            lambda _count: "Authorization: ***",
            _STRICT_AUTH_RULES,
            small=20_000,
            label="the leading ampersand run pin",
        )

    @pytest.mark.timing
    def test_known_scheme_comma_run_stays_linear(self) -> None:
        """A known-scheme value whose leading comma-OWS run grows
        N -> 2N -> 4N before a credential token. The value scan crosses each
        separator once."""
        _assert_exact_then_linear_steps(
            lambda count: "Authorization: Bearer " + ", " * count + "TOPSECRET123",
            lambda _count: "Authorization: Bearer ***",
            _STRICT_AUTH_RULES,
            small=20_000,
            label="the known-scheme comma run pin",
        )

    @pytest.mark.timing
    def test_quote_barrier_prefix_flood_stays_linear(self) -> None:
        """Repeated quoted opener-looking prose before an orphan-closer auth
        header grows N -> 2N -> 4N. Quote barriers advance one byte at a time
        rather than rescanning the line."""
        _assert_exact_then_linear_steps(
            lambda count: 'error="expected [" ' * count
            + "Proxy-Authorization: ] mac=TOPSECRET123",
            lambda count: 'error="expected [" ' * count
            + "Proxy-Authorization: ***",
            _STRICT_AUTH_RULES,
            small=5_000,
            label="the quote barrier prefix flood pin",
        )

    @pytest.mark.timing
    @pytest.mark.parametrize(
        ("prefix", "unit", "suffix", "expected", "rules", "small"),
        [
            (
                "Authorization: ",
                '""&',
                "Z",
                "Authorization: ***",
                _STRICT_AUTH_RULES,
                1_000,
            ),
            (
                "Authorization: ",
                '"")',
                "Z",
                "Authorization: ***",
                _STRICT_AUTH_RULES,
                1_000,
            ),
            (
                "Authorization: tok",
                '&""',
                "Z",
                "Authorization: ***",
                _STRICT_AUTH_RULES,
                1_000,
            ),
            (
                "Authorization: tok",
                '&""',
                "",
                "Authorization: ***",
                _STRICT_AUTH_RULES,
                1_000,
            ),
            (
                "Authorization: tok",
                '&""',
                "&status=200",
                "Authorization: ***&status=200",
                _STRICT_AUTH_RULES,
                1_000,
            ),
            (
                "Authorization: tok",
                '&""',
                "& status=200",
                "Authorization: ***& status=200",
                _STRICT_AUTH_RULES,
                1_000,
            ),
            (
                "Authorization: *** ",
                '""&',
                "Z",
                "Authorization: *** ***",
                _STRICT_AUTH_RULES,
                1_000,
            ),
            (
                "curl -H 'Authorization: ",
                '""&',
                "Z' -X GET",
                "curl -H 'Authorization: ***' -X GET",
                _STRICT_AUTH_RULES,
                1_000,
            ),
            (
                'curl -H "Authorization: ',
                '""&',
                'Z" -X GET',
                'curl -H "Authorization: ***" -X GET',
                _STRICT_AUTH_RULES,
                1_000,
            ),
            (
                "Authorization: ",
                r'\"\"&',
                "Z",
                "Authorization: ***",
                _STRICT_AUTH_RULES,
                1_000,
            ),
            (
                "x-api-key: ",
                '""&',
                "Z",
                "x-api-key: ***",
                ["api_key_headers"],
                1_000,
            ),
            (
                "Authorization: Bearer tok",
                '&""',
                "Z",
                "Authorization: Bearer ***",
                _STRICT_AUTH_RULES,
                1_000,
            ),
            (
                "Authorization: tok",
                '& ""',
                "Z",
                "Authorization: ***",
                _STRICT_AUTH_RULES,
                1_000,
            ),
            (
                "Authorization: tok",
                '; ""',
                "Z",
                "Authorization: ***",
                _STRICT_AUTH_RULES,
                500,
            ),
            (
                "Authorization: tok",
                '; ""',
                "",
                "Authorization: ***",
                _STRICT_AUTH_RULES,
                500,
            ),
        ],
        ids=[
            "empty-amp-dirty",
            "empty-paren-dirty",
            "tok-amp-empty-dirty",
            "tok-amp-empty-clean-eof",
            "tok-amp-empty-field-suffix",
            "tok-amp-empty-space-field-suffix",
            "masked-prefix-empty-amp-dirty",
            "wrapped-empty-amp-dirty",
            "same-quote-wrapped-empty-amp-dirty",
            "escaped-empty-amp-dirty",
            "api-key-empty-amp-dirty",
            "bearer-tok-amp-empty-dirty",
            "tok-amp-space-empty-dirty",
            "tok-semi-space-empty-dirty",
            "tok-semi-space-empty-clean-eof",
        ],
    )
    def test_empty_quote_tail_floods_stay_linear(
        self,
        prefix: str,
        unit: str,
        suffix: str,
        expected: str,
        rules: list[str],
        small: int,
    ) -> None:
        """Repeated empty-quote structural tails grow N -> 2N -> 4N without
        rescanning the remaining suffix or recursing per empty quote pair."""
        _assert_exact_then_linear_steps(
            lambda count: prefix + unit * count + suffix,
            lambda _count: expected,
            rules,
            small=small,
            label=f"the empty-quote tail flood pin ({unit!r})",
        )

    @pytest.mark.timing
    def test_compiled_redactor_empty_quote_tail_flood_stays_linear(self) -> None:
        """Single-pass CompiledRedactor strict-auth scans stay linear over
        repeated empty-quote ampersand tails."""
        redactor = tors.CompiledRedactor(
            [tors.Rule.builtin("strict", "log:auth_headers_strict")]
        )
        small = 1_000
        sizes = (small, 2 * small, 4 * small)
        texts = ["Authorization: " + '""&' * count + "Z" for count in sizes]
        for text in texts:
            out = redactor.scrub(text)
            assert out == "Authorization: ***"
            assert redactor.scrub(out) == out

        def measure() -> list[float]:
            cpus: list[float] = []
            for index in range(len(texts) - 1):
                small_ms, large_ms = min_thread_cpu_pair_ms(
                    lambda text=texts[index]: redactor.scrub(text),
                    lambda text=texts[index + 1]: redactor.scrub(text),
                )
                cpus.extend([small_ms, large_ms])
            return cpus

        def check(pair: Sequence[float]) -> None:
            _assert_linear_per_doubling(pair[0], pair[1], 2, LINEAR_GATE_PER_DOUBLING)

        first_clean_ratio(
            measure,
            check,
            samples=3,
            label="the compiled-redactor empty-quote tail flood pin",
        )

    @pytest.mark.timing
    def test_repeated_correlation_status_tails_stay_linear(self) -> None:
        """Repeated correlation headers, repeated spaced status diagnostics,
        and repeated bare `::` tails (N -> 2N -> 4N) keep the iterative tail
        landing and inline correlation filter on single forward walks."""
        token = "Authorization: Bearer~2cfeea2142b1"
        _assert_exact_then_linear_steps(
            lambda count: (token + " :: 401 ") * count,
            lambda count: (token + " :: 401 ") * count,
            _STRICT_AUTH_RULES,
            small=2_000,
            label="the repeated correlation header flood pin",
        )
        _assert_exact_then_linear_steps(
            lambda count: token + " :: 401" * count,
            lambda count: token + " :: 401" * count,
            _STRICT_AUTH_RULES,
            small=10_000,
            label="the repeated correlation status tail flood pin",
        )
        _assert_exact_then_linear_steps(
            lambda count: token + " ::" * count,
            lambda count: token + " ::" * count,
            _STRICT_AUTH_RULES,
            small=10_000,
            label="the repeated correlation bare colon tail flood pin",
        )
        _assert_exact_then_linear_steps(
            lambda count: token + " :: SECRET" * count,
            lambda _count: token + " ***",
            _STRICT_AUTH_RULES,
            small=5_000,
            label="the repeated malformed correlation status tail flood pin",
        )


# --- scrub_log_text: anchor-handoff and quote-lookahead floods ---------------------
#
# The interval-subsumption memo bounds every partial-owner scan to one value
# span; failing multi-hop chains record their hop offsets; and the backslash
# and whitespace lookahead paths stay single forward walks. Each cell pins
# exact output at N, 2N, and 4N and both adjacent growth ratios.


class TestAnchorHandoffAndQuoteLookaheadScaling:
    @pytest.mark.timing
    def test_following_auth_header_boundaries_stay_linear(self) -> None:
        """Each comma-separated Authorization header owns only its token, not
        the remaining header chain. Proving that boundary must stop at the
        next canonical anchor rather than rescanning the suffix per header."""
        _assert_exact_then_linear_steps(
            lambda count: "Authorization: Bearer abc," * count
            + 'Authorization: Bearer "abc" tail',
            lambda count: "Authorization: Bearer ***," * count
            + "Authorization: Bearer *** tail",
            ["auth_headers_strict"],
            small=10_000,
            label="the following Authorization-header boundary flood pin",
        )

    @pytest.mark.timing
    def test_redacted_legacy_owner_chains_stay_linear(self) -> None:
        """Already-redacted legacy owners must use their fixed-point proof
        directly rather than rescanning the remaining header chain per hop."""
        _assert_exact_then_linear_steps(
            lambda count: 'access_token=\\"tok\\" '
            + "Authorization: Bearer ***," * count
            + "refresh_token=tail",
            lambda count: 'access_token=\\"***\\" '
            + "Authorization: Bearer ***," * count
            + "refresh_token=***",
            ["oauth_tokens", "auth_headers"],
            small=200,
            label="the redacted legacy-owner chain flood pin",
        )

    @pytest.mark.timing
    def test_a_single_hop_interval_subsumption_flood_stays_linear(self) -> None:
        """`x-api-key: ` followed by N pipe-separated dirty OAuth anchors and a
        credential tail (N -> 2N -> 4N): the first value scan rejects the dirty
        tail and records its span, so every later anchor hits interval
        subsumption in O(1). A restarted scan per anchor grows quadratically."""
        _assert_exact_then_linear_steps(
            lambda count: "x-api-key: " + "access_token=a|" * count + " secret",
            lambda _count: "x-api-key: ***",
            ["api_key_headers", "oauth_tokens"],
            small=20_000,
            label="the single-hop interval-subsumption flood pin",
        )

    @pytest.mark.timing
    def test_a_nested_delimiter_interval_subsumption_flood_stays_linear(self) -> None:
        """Back-to-back glued `x-api-key:access_token=` delimiters ending in a
        clean token (N -> 2N -> 4N): one value scan covers the whole run and
        every later delimiter subsumes into it in O(1)."""
        _assert_exact_then_linear_steps(
            lambda count: "x-api-key:access_token=" * count + "tok",
            lambda _count: "x-api-key:access_token=***",
            ["api_key_headers", "oauth_tokens"],
            small=10_000,
            label="the nested delimiter interval-subsumption flood pin",
        )

    @pytest.mark.timing
    def test_nested_total_owner_handoffs_stay_linear(self) -> None:
        """Nested API-key anchors ending in one credential must be evaluated
        once, not rescanned as a complete successful chain from every header.
        """
        _assert_exact_then_linear_steps(
            lambda count: "x-api-key: " * count + "tok",
            lambda count: "x-api-key: " * count + "***",
            ["api_key_headers"],
            small=2_000,
            label="the nested total-owner handoff flood pin",
        )

    @pytest.mark.timing
    def test_a_multi_hop_failing_chain_flood_stays_linear(self) -> None:
        """N semicolon-separated clean OAuth hops followed by a credential
        tail (N -> 2N -> 4N): the chain fails closed at the tail and records
        each hop offset once, so no hop is expanded twice across the record."""
        _assert_exact_then_linear_steps(
            lambda count: "x-api-key: " + "access_token=t;" * count + " secret",
            lambda _count: "x-api-key: ***",
            ["api_key_headers", "oauth_tokens"],
            small=10_000,
            label="the multi-hop failing chain flood pin",
        )

    @pytest.mark.timing
    def test_a_quoted_cookie_multi_hop_failing_chain_flood_stays_linear(self) -> None:
        """N space-separated quoted `Cookie:` hops followed by a credential
        tail (N -> 2N -> 4N): the partial cookie owner fails closed at the
        tail, and its quoted owner spans subsume into one forward scan."""
        _assert_exact_then_linear_steps(
            lambda count: "x-api-key: " + 'Cookie: "sid=a" ' * count + "secret",
            lambda _count: "x-api-key: ***",
            ["api_key_headers", "cookie_headers"],
            small=10_000,
            label="the quoted Cookie multi-hop failing chain flood pin",
        )

    @pytest.mark.timing
    @pytest.mark.parametrize(
        ("build", "small", "label"),
        [
            (
                lambda count: '{"hdr": "Authorization: '
                + r'\\" ' * count
                + 'a"}',
                200_000,
                "the backslash-quote lookahead flood pin",
            ),
            (
                lambda count: '{"hdr": "Authorization: '
                + "\\" * count
                + '" '
                + " " * count
                + 'a"}',
                1_000_000,
                "the backslash and whitespace lookahead flood pin",
            ),
        ],
        ids=["backslash-quote", "backslash-whitespace"],
    )
    def test_backslash_and_whitespace_lookahead_floods_stay_linear(
        self, build: Callable[[int], str], small: int, label: str
    ) -> None:
        """JSON-embedded `Authorization:` values with growing even backslash
        runs or a growing backslash run followed by a whitespace run
        (N -> 2N -> 4N). The suffix lookahead must advance once per run rather
        than rescanning the remainder per quote or backslash."""
        _assert_exact_then_linear_steps(
            build,
            lambda _count: '{"hdr": "Authorization: ***"}',
            ["auth_headers_strict"],
            small=small,
            label=label,
        )

    @pytest.mark.timing
    def test_a_structural_closer_run_lookahead_stays_linear(self) -> None:
        """A saved escaped-OAuth closer followed by N structural closers and a
        clean logfmt suffix (N -> 2N -> 4N). The suffix classifier must consume
        the whole run once instead of reclassifying it at every bracket."""
        _assert_exact_then_linear_steps(
            lambda count: '{"hdr": "access_token=\\"a\\"'
            + "}" * count
            + ' status=200"}',
            lambda count: '{"hdr": "access_token=\\"***\\"'
            + "}" * count
            + ' status=200"}',
            ["oauth_tokens"],
            small=100_000,
            label="the structural-closer lookahead flood pin",
        )

    @pytest.mark.timing
    def test_repr_key_closer_retries_stay_linear(self) -> None:
        """Repeated noncanonical key closers must not each rescan the remaining
        unclosed array value. The complete sibling parser either accepts one
        closer or rejects the sequence after bounded forward work."""
        _assert_exact_then_linear_steps(
            lambda count: 'x-api-key: access_token="tok1\\\\", "'
            + '\\\\": [' * count
            + "0",
            lambda _count: "x-api-key: ***",
            ["api_key_headers", "oauth_tokens"],
            small=5_000,
            label="the repr key-closer retry flood pin",
        )

    @pytest.mark.timing
    def test_list_wrapped_empty_frame_chain_stays_linear(self) -> None:
        """A bracketed list holding N matched empty bearer frames and a final
        empty api-key frame grows N -> 2N -> 4N. The lane scan shares one
        bracket snapshot across owner scans, so the empty chain stays
        unchanged in linear time."""
        _assert_exact_then_linear_steps(
            lambda count: "["
            + "(Authorization: Bearer ), " * count
            + "(x-api-key: )] status=200",
            lambda count: "["
            + "(Authorization: Bearer ), " * count
            + "(x-api-key: )] status=200",
            "all",
            small=4_000,
            label="the list-wrapped empty frame chain pin",
        )

    @pytest.mark.timing
    def test_excess_closer_list_wrapped_chain_stays_linear(self) -> None:
        """A bracketed list holding N excess-closer bearer frames and a final
        api-key frame grows N -> 2N -> 4N. Excess closers mark the shared
        bracket state dirty once, and the final frame still fails closed."""
        _assert_exact_then_linear_steps(
            lambda count: "["
            + "(Authorization: Bearer )), " * count
            + "(x-api-key: )] status=200",
            lambda count: "["
            + "(Authorization: Bearer )), " * count
            + "(x-api-key: ***",
            "all",
            small=4_000,
            label="the excess closer list-wrapped chain pin",
        )

    @pytest.mark.timing
    def test_out_of_order_multi_anchor_boundary_flood_stays_linear(self) -> None:
        """Repeated single-line multi-anchor boundaries with out-of-order anchor
        positions grow N -> 2N -> 4N. Persistent bracket snapshots answer each
        boundary query in O(1) regardless of lookup order."""
        _assert_exact_then_linear_steps(
            lambda count: (
                "Authorization: Bearer tok (Authorization: ) (Authorization: ) trailing status=200 "
                * count
            ),
            lambda _count: (
                "Authorization: Bearer *** (Authorization: ***(Authorization: *** status=200 "
            ),
            _STRICT_AUTH_RULES,
            small=2_000,
            label="the out-of-order multi-anchor boundary flood pin",
        )

    @pytest.mark.timing
    def test_folded_dense_anchor_candidates_stay_linear(self) -> None:
        """N -> 2N fields of one folded dense log (every field produces a
        surviving candidate in both lanes): folded anchor reconciliation must
        order the candidate streams in linear time rather than sorting the
        input-sized candidate set three times."""
        redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])

        def build(fields: int) -> str:
            return "x-api-key: secret123 \u200b" * fields

        def expected(fields: int) -> str:
            return ("x-api-key: *** \u200b" * (fields - 1)) + "x-api-key: ***"

        small_fields = 8_000
        large_fields = 2 * small_fields
        small_text = build(small_fields)
        large_text = build(large_fields)
        assert (
            redactor.scrub_folded(small_text, mode="nfkc_default_ignorable")
            == expected(small_fields)
        )
        assert (
            redactor.scrub_folded(large_text, mode="nfkc_default_ignorable")
            == expected(large_fields)
        )
        _assert_linear_pair(
            lambda: redactor.scrub_folded(
                small_text, mode="nfkc_default_ignorable"
            ),
            lambda: redactor.scrub_folded(
                large_text, mode="nfkc_default_ignorable"
            ),
            factor=large_fields // small_fields,
            label="the folded dense anchor reconciliation pin",
        )

    @pytest.mark.timing
    def test_query_anchor_partial_owner_floods_stay_linear(self) -> None:
        """Repeated `&api_key=a` and `?api_key=a ` partial-owner anchors inside
        an API-key header (N -> 2N -> 4N) resolve through the cached handoff
        chain instead of rescanning the remaining suffix per anchor."""
        rules = ["api_key_headers", "uri_query_creds_extended"]
        _assert_exact_then_linear_steps(
            lambda count: "x-api-key: " + "&api_key=a" * count + " secret",
            lambda _count: "x-api-key: ***",
            rules,
            small=5_000,
            label="the query-anchor ampersand partial-owner flood pin",
        )
        _assert_exact_then_linear_steps(
            lambda count: "x-api-key: " + "?api_key=a " * count + "secret",
            lambda _count: "x-api-key: ***",
            rules,
            small=5_000,
            label="the query-anchor space partial-owner flood pin",
        )

    @pytest.mark.timing
    def test_wrapped_owner_provenance_stays_linear(self) -> None:
        """Serialized wrapper state must not be rebuilt per owner probe."""

        def build(count: int) -> str:
            return json.dumps(
                [
                    {"msg": 'x-api-key: outer x-api-key: "secret"'}
                    for _ in range(count)
                ],
                separators=(",", ":"),
            )

        def expected(count: int) -> str:
            return build(count).replace(
                'x-api-key: outer x-api-key: \\"secret\\"',
                "x-api-key: ***",
            )

        _assert_exact_then_linear_steps(
            build,
            expected,
            "all",
            small=1_000,
            label="the serialized wrapper owner-provenance flood pin",
        )

    @pytest.mark.timing
    def test_repeated_enclosing_wrapper_headers_stay_linear(self) -> None:
        """Repeated header rows inside an enclosing wrapper must not copy the
        growing serialized-wrapper arity map into each temporary probe/owner
        memo. Each row contributes wrapper keyed by its absolute header start;
        a per-anchor deep clone makes the row scan quadratic in the row count."""
        line = "'" + 'Authorization: "Bearer secret", ' * 4 + "'"
        expected_line = "'" + 'Authorization: "Bearer ***", ' * 4 + "'"

        _assert_exact_then_linear_steps(
            lambda count: "\n".join([line] * count),
            lambda count: "\n".join([expected_line] * count),
            ["auth_headers_strict"],
            small=1_000,
            label="the repeated enclosing-wrapper header pin",
        )

    @pytest.mark.timing
    def test_repeated_nested_auth_cookie_headers_stay_linear(self) -> None:
        """Repeated single-line `Authorization: Bearer Cookie: sid=s1 ` headers
        under `LOG_RULES_ALL` (N -> 2N -> 4N): each auth header delegates its
        bare `Cookie:` anchor to `cookie_headers`, which consumes through EOL.
        Proving each bare cookie anchor must reuse line-tail scan state rather
        than rescanning to EOL from every header in O(N^2)."""
        _assert_exact_then_linear_steps(
            lambda count: "Authorization: Bearer Cookie: sid=s1 " * count,
            lambda _count: "Authorization: Bearer Cookie: ***",
            "all",
            small=1_000,
            label="the repeated nested auth-cookie header pin",
        )

    @pytest.mark.timing
    def test_stateful_bare_cookie_anchor_floods_stay_linear(self) -> None:
        """Repeated single-line bare cookie anchors inside inner quotes,
        escaped inner quotes, and alternating outer quote wrappers (N -> 2N ->
        4N) reuse line-scoped tail state instead of rescanning to EOL per
        header."""
        _assert_exact_then_linear_steps(
            lambda count: 'Authorization: Bearer Cookie: sid="s1" ' * count,
            lambda _count: "Authorization: Bearer *** *** ",
            "all",
            small=2_000,
            label="the inner-quoted bare-cookie anchor pin",
        )
        _assert_exact_then_linear_steps(
            lambda count: r'Authorization: Bearer Cookie: sid=\"s1\" ' * count,
            lambda _count: "Authorization: Bearer Cookie: ***",
            "all",
            small=2_000,
            label="the escaped-quote bare-cookie anchor pin",
        )
        _assert_exact_then_linear_steps(
            lambda count: (
                '"Authorization: Bearer Cookie: sid=s1 " '
                "'Authorization: Bearer Cookie: sid=s1 ' "
            )
            * count,
            lambda count: (
                '"Authorization: Bearer ***" ' "'Authorization: Bearer ***' "
            )
            * count,
            "all",
            small=1_000,
            label="the alternating outer-quote bare-cookie anchor pin",
        )

    @pytest.mark.timing
    def test_nested_encoded_bare_cookie_anchor_floods_stay_linear(self) -> None:
        """Repeated bare cookie anchors inside a JSON-in-JSON enclosing
        encoded frame, and inside an outer bare scan wrapping one (N -> 2N ->
        4N), coexist through inline plain slots and lazily allocated encoded
        slots without repeated suffix rescans."""
        _assert_exact_then_linear_steps(
            lambda count: (
                '{"body": "{\\"log\\": \\"req '
                + "Authorization: Bearer Cookie: sid=s1 " * count
                + '\\", \\"ok\\": 1}"}'
            ),
            lambda _count: (
                '{"body": "{\\"log\\": \\"req Authorization: Bearer Cookie: ***\\", \\"ok\\": 1}"}'
            ),
            "all",
            small=2_000,
            label="the nested encoded bare-cookie anchor pin",
        )
        _assert_exact_then_linear_steps(
            lambda count: (
                '"req Authorization: Bearer Cookie: sid=s0 {\\"log\\": \\"req '
                + "Authorization: Bearer Cookie: sid=s1 " * count
                + '\\", \\"ok\\": 1} tail"'
            ),
            lambda _count: '"req Authorization: Bearer Cookie: ***"',
            "all",
            small=1_000,
            label="the outer bare nested encoded bare-cookie anchor pin",
        )

    @pytest.mark.timing
    def test_compiled_redactor_bare_cookie_anchor_flood_stays_linear(self) -> None:
        """Compiled api_key_headers + cookie_headers sharing one line memo
        resolve repeated nested bare cookie anchors (N -> 2N) without
        per-header rescans."""
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.builtin("api", "log:api_key_headers"),
                tors.Rule.builtin("cookie", "log:cookie_headers"),
            ]
        )
        sizes = (1_000, 2_000)
        texts = ["X-API-Key: Cookie: sid=s1 " * count for count in sizes]
        for text in texts:
            out = redactor.scrub(text)
            assert out == "X-API-Key: Cookie: ***"
            assert redactor.scrub(out) == out

        _assert_linear_pair(
            lambda: redactor.scrub(texts[0]),
            lambda: redactor.scrub(texts[1]),
            factor=2,
            label="the compiled redactor bare-cookie anchor pin",
        )

    @pytest.mark.timing
    @pytest.mark.parametrize(
        ("build", "expected", "small", "label"),
        [
            (
                lambda count: '"req Authorization: Bearer Cookie: sid=s0" ' * count,
                lambda _count: '"req Authorization: Bearer *** *** ',
                300,
                "the outer-quoted bare-cookie anchor pin",
            ),
            (
                lambda count: '"req Authorization: Bearer Cookie: ***" ' * count,
                lambda count: '"req Authorization: Bearer Cookie: ***" ' * count,
                300,
                "the already-masked outer-quoted bare-cookie anchor pin",
            ),
            (
                lambda count: r'Authorization: Bearer Cookie: sid=\"s1 ' * count,
                lambda _count: "Authorization: Bearer Cookie: ***",
                1_000,
                "the unbalanced escaped-quote bare-cookie anchor pin",
            ),
            (
                lambda count: (
                    r'Authorization: Bearer Cookie: sid=\"s1 '
                    r'Authorization: Bearer Cookie: sid=s2\" '
                )
                * count,
                lambda _count: "Authorization: Bearer Cookie: ***",
                1_000,
                "the cross-header escaped-quote bare-cookie anchor pin",
            ),
        ],
        ids=[
            "outer-quoted",
            "already-masked-outer-quoted",
            "unbalanced-escaped-quote",
            "cross-header-escaped-quote",
        ],
    )
    def test_repeated_stateful_bare_cookie_headers_stay_linear(
        self,
        build: Callable[[int], str],
        expected: Callable[[int], str],
        small: int,
        label: str,
    ) -> None:
        """Repeated single-line stateful bare-cookie headers where an outer
        wrapper quote or escaped quote span crosses later anchor starts
        (N -> 2N -> 4N) must reuse certified neutral tail state instead of
        rescanning to EOL per header."""
        for rules in ("all", ["auth_headers_strict", "cookie_headers"]):
            _assert_exact_then_linear_steps(
                build,
                expected,
                rules,
                small=small,
                label=f"{label} ({rules})",
            )

    @pytest.mark.timing
    def test_repeated_masked_escaped_quote_bare_cookie_headers_stay_linear(
        self,
    ) -> None:
        """Repeated bare-cookie headers whose values begin with an escaped
        quote immediately after `***` (N -> 2N -> 4N) must simulate their
        interior start and splice into certified line-tail state rather than
        rescanning to EOL per header."""
        for rules in ("all", ["auth_headers_strict", "cookie_headers"]):
            _assert_exact_then_linear_steps(
                lambda count: (
                    r'Authorization: Bearer Cookie: ***\"post\" Cookie: sid=s2 '
                    * count
                ),
                lambda _count: r'Authorization: Bearer Cookie: ***\"post\" Cookie: ***',
                rules,
                small=300,
                label=f"the masked escaped-quote bare-cookie anchor pin ({rules})",
            )

    @pytest.mark.timing
    @pytest.mark.parametrize(
        ("build", "expected", "rule_sets", "small", "label"),
        [
            (
                lambda count: '"Authorization: Bearer "" " ' * count,
                lambda _count: '"Authorization: Bearer ***" " ',
                ("all", ["auth_headers_strict", "cookie_headers"]),
                200,
                "the outer-quoted empty-credential header pin",
            ),
            (
                lambda count: '"Authorization: Bearer "":: 401 " ' * count,
                lambda count: '"' + 'Authorization: Bearer ***"' * count + " ",
                ("all", ["auth_headers_strict", "cookie_headers"]),
                150,
                "the outer-quoted empty-credential status-colon header pin",
            ),
            (
                lambda count: '"Authorization: x ""! " ' * count,
                lambda count: '"' + 'Authorization: ***"' * count + " ",
                ("all", ["auth_headers_strict", "cookie_headers"]),
                150,
                "the outer-quoted unknown-scheme empty-quote tail header pin",
            ),
            (
                lambda count: '"x-api-key: "":: 401 " ' * count,
                lambda count: '"' + 'x-api-key: ***"' * count + " ",
                ("all", ["api_key_headers"]),
                150,
                "the outer-quoted api-key empty-credential status-colon header pin",
            ),
            (
                lambda count: '"Authorization: x "" !" ' * count,
                lambda count: '"Authorization: ***" ' * count,
                ("all", ["auth_headers_strict"]),
                200,
                "the outer-quoted unknown-scheme empty-quote spaced-punctuation tail pin",
            ),
            (
                lambda count: '"Authorization: x "" y" ' * count,
                lambda count: '"Authorization: ***" ' * count,
                ("all", ["auth_headers_strict"]),
                200,
                "the outer-quoted unknown-scheme empty-quote spaced-word tail pin",
            ),
            (
                lambda count: '"Authorization: x "" ! " ' * count,
                lambda count: '"Authorization: ***" ' * count,
                ("all", ["auth_headers_strict"]),
                200,
                "the double-spaced outer-quoted unknown-scheme empty-quote tail pin",
            ),
            (
                lambda count: ('"Authorization: x "" y" ' + '"authorization=x "" y" ') * count,
                lambda count: ('"Authorization: ***" "authorization=***" ') * count,
                ("all", ["auth_headers_strict"], ["auth_headers_strict", "cookie_headers"]),
                100,
                "mixed-delimiter-spaced-word",
            ),
            (
                lambda count: ('"Authorization: x "" !" ' + '"authorization=x "" !" ') * count,
                lambda count: ('"Authorization: ***" "authorization=***" ') * count,
                ("all", ["auth_headers_strict"], ["auth_headers_strict", "cookie_headers"]),
                100,
                "mixed-delimiter-spaced-punct",
            ),
            (
                lambda count: (
                    '"Authorization: x "":: 401 " ' + '"authorization=x "":: 401 " '
                )
                * count,
                lambda count: (
                    '"Authorization: ***"'
                    + ('authorization=***"Authorization: ***"') * (count - 1)
                    + 'authorization=***" '
                ),
                ("all", ["auth_headers_strict"], ["auth_headers_strict", "cookie_headers"]),
                100,
                "mixed-delimiter-status-colon",
            ),
            (
                lambda count: (
                    '"Authorization: Bearer "" " ' + '"authorization=Bearer "" " '
                )
                * count,
                lambda _count: '"Authorization: Bearer ***" " ',
                ("all", ["auth_headers_strict"], ["auth_headers_strict", "cookie_headers"]),
                100,
                "mixed-delimiter-bearer-empty",
            ),
            (
                lambda count: (
                    '"Authorization: x "" y" '
                    + '"authorization=x "" y" '
                    + "'Authorization: x '' y' "
                    + "'authorization=x '' y' "
                )
                * count,
                lambda count: (
                    '"Authorization: ***" '
                    + '"authorization=***" '
                    + "'Authorization: ***' "
                    + "'authorization=***' "
                )
                * count,
                ("all", ["auth_headers_strict"], ["auth_headers_strict", "cookie_headers"]),
                100,
                "four-key-mixed-delimiter-spaced-word",
            ),
            (
                lambda count: '"authorization=Bearer "" " ' * count,
                lambda _count: '"authorization=Bearer ***" " ',
                ("all", ["auth_headers_strict"], ["auth_headers_strict", "cookie_headers"]),
                100,
                "eq-bearer-empty",
            ),
            (
                lambda count: '"authorization=x "":: 401 " ' * count,
                lambda count: '"' + 'authorization=***"' * count + " ",
                ("all", ["auth_headers_strict"], ["auth_headers_strict", "cookie_headers"]),
                100,
                "eq-status-colon",
            ),
            (
                lambda count: '"authorization=Bearer "":: 401 " ' * count,
                lambda count: '"' + 'authorization=Bearer ***"' * count + " ",
                ("all", ["auth_headers_strict"], ["auth_headers_strict", "cookie_headers"]),
                100,
                "eq-bearer-status",
            ),
        ],
        ids=[
            "empty-quote-space",
            "empty-quote-status-colon",
            "unknown-scheme-empty-quote-tail",
            "api-key-empty-quote-status-colon",
            "unknown-scheme-empty-quote-spaced-punctuation",
            "unknown-scheme-empty-quote-spaced-word",
            "unknown-scheme-empty-quote-double-spaced-tail",
            "mixed-delimiter-spaced-word",
            "mixed-delimiter-spaced-punct",
            "mixed-delimiter-status-colon",
            "mixed-delimiter-bearer-empty",
            "four-key-mixed-delimiter-spaced-word",
            "eq-bearer-empty",
            "eq-status-colon",
            "eq-bearer-status",
        ],
    )
    def test_repeated_outer_quoted_empty_credential_headers_stay_linear(
        self,
        build: Callable[[int], str],
        expected: Callable[[int], str],
        rule_sets: Sequence[str | list[str]],
        small: int,
        label: str,
    ) -> None:
        """Repeated outer-quoted empty-credential headers (N -> 2N -> 4N) must
        not run unbounded strict tail scans to EOL before clamping to the
        enclosing wrapper quote."""
        for rules in rule_sets:
            _assert_exact_then_linear_steps(
                build,
                expected,
                rules,
                small=small,
                label=f"{label} ({rules})",
            )

    @pytest.mark.timing
    def test_repeated_strict_auth_header_anchors_stay_linear(self) -> None:
        """Repeated bare `Authorization: Bearer ` anchors under strict auth grow
        N -> 2N -> 4N: each anchor probes the following owner boundary in place
        against the shared line caches, so the whole sweep stays linear."""
        _assert_exact_then_linear_steps(
            lambda count: "Authorization: Bearer " * count,
            lambda _count: "Authorization: Bearer ***",
            ["auth_headers_strict"],
            small=5_000,
            label="the repeated strict-auth anchor flood pin",
        )


# --- scrub_log_text: quoted header lists, quoted cookies, and serialized arrays ---
#
# Each flood grows one adversarial axis inside a single header value or
# serialized array so a lookahead-to-record-end, a re-scanning prefix walk, or
# a recursive prose reentry would grow superlinearly and trip the N/2N/4N
# sweep. Every cell pins the exact output (and its one-call fixed point) first.


class TestQuotedHeaderListFloodScaling:
    @pytest.mark.timing
    def test_a_quoted_comma_list_flood_stays_linear(self) -> None:
        """80k -> 160k quoted elements in one api-key list (N/2N/4N)."""
        _assert_exact_then_linear_steps(
            lambda count: 'x-api-key: ' + '"a", ' * count + '"secret"',
            lambda _count: 'x-api-key: ***',
            ['api_key_headers'],
            small=40_000,
            label="the quoted comma list flood pin",
        )

    @pytest.mark.timing
    def test_a_mixed_comma_list_flood_stays_linear(self) -> None:
        """A bare leading element followed by quoted list elements."""
        _assert_exact_then_linear_steps(
            lambda count: 'x-api-key: k1, ' + '"a", ' * count + '"secret"',
            lambda _count: 'x-api-key: ***',
            ['api_key_headers'],
            small=40_000,
            label="the mixed comma list flood pin",
        )

    @pytest.mark.timing
    def test_an_unclosed_quote_flood_stays_linear(self) -> None:
        """Repeated unclosed quoted elements must recover in one pass."""
        _assert_exact_then_linear_steps(
            lambda count: 'x-api-key: ' + '"a, ' * count,
            lambda _count: 'x-api-key: ***, ',
            ['api_key_headers'],
            small=40_000,
            label="the unclosed quote flood pin",
        )

    @pytest.mark.timing
    def test_a_mixed_quoted_sibling_key_flood_stays_linear(self) -> None:
        """Repeated `k1, "a": "b", ` units must classify one element per step."""
        _assert_exact_then_linear_steps(
            lambda count: 'x-api-key: k1, "a": "b", ' * count,
            lambda count: 'x-api-key: ***, "a": "b", ' * count,
            ['api_key_headers'],
            small=20_000,
            label="the mixed quoted sibling-key flood pin",
        )


class TestCommaJoinedCookieFloodScaling:
    @pytest.mark.timing
    def test_a_comma_joined_quoted_cookie_flood_stays_linear(self) -> None:
        """A quoted cookie pair followed by a growing comma-joined tail."""
        _assert_exact_then_linear_steps(
            lambda count: 'Cookie: theme="dark", ' + 'a=v, ' * count + 'session=secret',
            lambda _count: 'Cookie: ***',
            ['cookie_headers'],
            small=40_000,
            label="the comma-joined quoted cookie flood pin",
        )


class TestSerializedHeaderArrayFloodScaling:
    @pytest.mark.timing
    def test_flat_array_and_backslash_run_floods_stay_linear(self) -> None:
        """Flat array elements and one growing backslash run (N/2N/4N)."""
        _assert_exact_then_linear_steps(
            lambda count: '{"x-api-key": [' + '"a", ' * count + '"a"]}',
            lambda count: '{"x-api-key": [' + '"***", ' * count + '"***"]}',
            ['api_key_headers'],
            small=30_000,
            label="the flat serialized array flood pin",
        )
        _assert_exact_then_linear_steps(
            lambda count: '{"x-api-key": ["' + '\\' * count + '", "b"]}',
            lambda _count: '{"x-api-key": ["***", "***"]}',
            ['api_key_headers'],
            small=50_000,
            label="the serialized array backslash-run flood pin",
        )

    @pytest.mark.timing
    def test_unknown_scheme_array_backslash_run_stays_linear(self) -> None:
        """A serialized-array element whose unknown-scheme credential carries a
        long backslash run (2,000 -> 8,000, 4x) must prove its escaped
        horizontal whitespace in stride time rather than rescanning the run at
        every byte inside the single-token and comma-list proof loops."""
        _assert_exact_then_linear(
            lambda count: '{"authorization": ["CustomScheme a'
            + "\\" * count
            + 'b"]}',
            lambda _count: '{"authorization": ["CustomScheme ***"]}',
            None,
            small=2_000,
            large=8_000,
            label="the unknown-scheme serialized-array backslash-run flood pin",
        )

    @pytest.mark.timing
    def test_an_escaped_backslash_whitespace_lookahead_flood_stays_linear(self) -> None:
        """A growing whitespace run after an escaped backslash lookahead."""
        _assert_exact_then_linear_steps(
            lambda count: '{"x-api-key": ["a\\",' + ' ' * count + '"b"]}',
            lambda _count: '{"x-api-key": ["***"***]}',
            ['api_key_headers'],
            small=100_000,
            label="the serialized array escaped-backslash whitespace flood pin",
        )

    @pytest.mark.timing
    def test_reentry_and_nested_watermark_floods_stay_linear(self) -> None:
        """Growing legacy, prose, and no-prose nested watermark floods."""
        unit = '{"authorization": ["a", "authorization": ["a", '
        masked = '{"authorization": ["***", "***"*** ***, '

        _assert_exact_then_linear_steps(
            lambda count: unit * count,
            lambda count: unit + masked * (count - 1),
            ['auth_headers'],
            small=2_000,
            label="the serialized array reentry flood pin",
        )
        _assert_exact_then_linear_steps(
            lambda count: '{"cookie": ["a", {"cookie": ["a", ' * count
            + '""'
            + ']}' * count,
            lambda _count: '{"cookie": ["a", {"cookie": ***',
            ['cookie_headers'],
            small=2_000,
            label="the serialized array nested watermark flood pin",
        )
        _assert_exact_then_linear_steps(
            lambda count: '{"cookie": ["a=1", {"cookie": ["a=1", ' * count,
            lambda _count: '{"cookie": ["***", {"cookie": ***',
            ['cookie_headers'],
            small=2_000,
            label="the serialized array nested collision flood pin",
        )
        _assert_exact_then_linear_steps(
            lambda count: '{"authorization": ["Bearer SECRET", {'
            '"authorization": ["Bearer SECRET", ' * count,
            lambda _count: '{"authorization": ["Bearer ***", {"authorization": ***',
            ['auth_headers_extended'],
            small=2_000,
            label="the serialized array extended nested collision flood pin",
        )

    @pytest.mark.timing
    def test_mixed_serializer_sibling_arrays_stay_linear(self) -> None:
        """Sibling arrays share one validated mixed-wrapper verdict."""

        def serialize(values: list[dict[str, list[str]]]) -> str:
            return json.dumps(repr(json.dumps(values)))

        _assert_exact_then_linear_steps(
            lambda count: serialize(
                [{"x-api-key": ["SECRETMARK42"]} for _ in range(count)]
            ),
            lambda count: serialize(
                [{"x-api-key": ["***"]} for _ in range(count)]
            ),
            ['api_key_headers'],
            small=1_000,
            label="the mixed serializer sibling array pin",
        )

    @pytest.mark.timing
    def test_many_sibling_deep_prose_records_stay_linear(self) -> None:
        """Sibling serialized prose elements whose escaped-quote credential
        sits at the element tail stay bounded to each element's content
        window. A scalar scan that runs past the element boundary into the
        remaining siblings grows with every sibling pair and trips the
        shared gate; bounding the reentry scan per element keeps the sweep
        linear."""
        prose = "lorem ipsum " * 10

        def assert_lane(
            header: str,
            rules: list[str],
            credential: str,
            masked: str,
            label: str,
            serializer_depth: int = 0,
            small: int = 200,
        ) -> None:
            def build(count: int) -> str:
                text = json.dumps({header: [prose + credential for _ in range(count)]})
                for _ in range(serializer_depth):
                    text = json.dumps(text)
                return text

            def expected(count: int) -> str:
                text = json.dumps({header: [prose + masked for _ in range(count)]})
                for _ in range(serializer_depth):
                    text = json.dumps(text)
                return text

            _assert_exact_then_linear_steps(
                build,
                expected,
                rules,
                small=small,
                label=label,
            )

        # The trailing escaped-quote run sits against the element's JSON
        # closing quote, so an unbounded scalar scan crosses into later siblings.
        assert_lane(
            "authorization",
            ["auth_headers"],
            'Authorization: Bearer "a\\\\',
            "Authorization: Bearer ***",
            "the many-sibling deep-prose records pin",
        )
        assert_lane(
            "authorization",
            ["auth_headers_extended"],
            'Authorization: Bearer "a\\\\',
            "Authorization: Bearer ***",
            "the many-sibling deep-prose extended records pin",
        )
        assert_lane(
            "cookie",
            ["cookie_headers"],
            'msg: Cookie: a="SECRETMARK42\\',
            "msg: Cookie: ***",
            "the many-sibling deep-prose cookie records pin",
        )
        assert_lane(
            "authorization",
            ["auth_headers_extended"],
            'Authorization: Bearer "a\\\\',
            "Authorization: Bearer ***",
            "the many-sibling depth-1 extended prose records pin",
            serializer_depth=1,
            small=50,
        )
        assert_lane(
            "cookie",
            ["cookie_headers"],
            'msg: Cookie: a="SECRETMARK42\\',
            "msg: Cookie: ***",
            "the many-sibling depth-1 cookie prose records pin",
            serializer_depth=1,
            small=50,
        )

    @pytest.mark.timing
    def test_nested_prose_array_siblings_stay_linear(self) -> None:
        """Nested serialized arrays inside sibling prose elements reuse the
        parent scan's derived encoding instead of rebuilding a fresh memo and
        rescanning the line prefix per sibling."""

        def assert_lane(header: str, rules: list[str], label: str) -> None:
            def build(count: int) -> str:
                return json.dumps(
                    {
                        header: [
                            json.dumps({header: ["plain text"]})
                            for _ in range(count)
                        ]
                    }
                )

            _assert_exact_then_linear_steps(
                build, build, rules, small=100, label=label
            )

        assert_lane(
            "cookie",
            ["cookie_headers"],
            "the nested sibling prose cookie array pin",
        )
        assert_lane(
            "authorization",
            ["auth_headers_extended"],
            "the nested sibling prose extended array pin",
        )

    @pytest.mark.timing
    def test_many_header_records_in_one_prose_element_stay_linear(self) -> None:
        """A single prose element holding many serialized header records keeps
        the encoded-frame floor monotonic instead of rescanning the element
        prefix per record."""

        def assert_lane(
            header: str,
            rules: list[str],
            raw: str,
            masked: str,
            label: str,
        ) -> None:
            def build(count: int, message: str = raw) -> str:
                inner = json.dumps([{"msg": message} for _ in range(count)])
                return json.dumps({header: [inner]})

            _assert_exact_then_linear_steps(
                build,
                lambda count: build(count, masked),
                rules,
                small=100,
                label=label,
            )

        assert_lane(
            "cookie",
            ["cookie_headers"],
            'Cookie: a="x"',
            "Cookie: ***",
            "the single-element many-record cookie pin",
        )
        assert_lane(
            "authorization",
            ["auth_headers_extended"],
            'Authorization: Bearer "SECRET"',
            "Authorization: Bearer ***",
            "the single-element many-record extended pin",
        )

    @pytest.mark.timing
    def test_a_deeply_nested_iterative_container_stack_stays_linear(self) -> None:
        """A growing nested array stack (N/2N/4N) walks iteratively."""
        _assert_exact_then_linear_steps(
            lambda count: '{"x-api-key": ' + '[' * count + '"k"' + ']' * count + '}',
            lambda count: '{"x-api-key": ' + '[' * count + '"***"' + ']' * count + '}',
            ['api_key_headers'],
            small=10_000,
            label="the deeply nested serialized array stack pin",
        )

    @pytest.mark.timing
    def test_serialized_query_and_correlation_tail_arrays_stay_linear(self) -> None:
        """Serialized header arrays whose elements are URI-query parameters or
        correlation status diagnostics (N -> 2N -> 4N) stay on the linear
        serialized-array driver."""
        _assert_exact_then_linear_steps(
            lambda count: '{"x-api-key": ['
            + '"?api_key=a", ' * count
            + '"?api_key=a"]}',
            lambda count: '{"x-api-key": [' + '"***", ' * count + '"***"]}',
            _API_KEY_LIST_RULES,
            small=5_000,
            label="the serialized query-parameter array flood pin",
        )
        _assert_exact_then_linear_steps(
            lambda count: '{"authorization": ['
            + '"Bearer~2cfeea2142b1 :: 401", ' * count
            + '"Bearer~2cfeea2142b1 :: 401"]}',
            lambda count: '{"authorization": [' + '"***", ' * count + '"***"]}',
            _STRICT_AUTH_RULES,
            small=5_000,
            label="the serialized correlation-tail array flood pin",
        )


# --- repair_json: deep + wide schemas ----------------------------------------------


def _deep_schema(levels: int) -> dict:
    schema: dict = {}
    node = schema
    for _ in range(levels):
        node["properties"] = {"a": {"type": "object"}}
        node = node["properties"]["a"]
    return schema


class TestRepairJsonSchemaScaling:
    @pytest.mark.timing
    def test_deep_schema_walk_stays_linear_in_depth(self) -> None:
        """40 -> 80 nested levels (2x, both under the documented 200-unit
        walk cap; past it the walk raises ValueError — that contract is
        pinned corpus-side): measured 0.15ms -> 0.32ms, ratio 2.1
        (linear), gate 3.0x per doubling. A per-level rescan of the
        accumulated schema path (the quadratic shape) measures 4x. Load-
        sensitive sub-millisecond ratios: the timing lane, the same
        discipline as the wide-schema sibling below."""
        small_schema = _deep_schema(40)
        large_schema = _deep_schema(80)
        _assert_linear_pair(
            lambda: tors.repair_json_loads("{}", schema=small_schema),
            lambda: tors.repair_json_loads("{}", schema=large_schema),
            factor=2,
            label="the deep-schema walk pin",
        )

    @pytest.mark.timing
    def test_wide_schema_stays_linear_in_properties(self) -> None:
        """The WIDE axis: a properties map scaling with the document's keys
        (the natural schema+doc shape) at 2500 -> 5000 properties (2x). Green
        since the lazy schema-side property index + the document-side
        EntryIndex landed (the per-key alignment scans became lookups):
        pre-fix ~4-4.6x per doubling (quadratic), post-fix ~2.1-2.3x per
        doubling, byte-identical output."""

        def build(w: int) -> tuple[str, dict]:
            schema = {
                "type": "object",
                "properties": {f"k{i}": {"type": "string"} for i in range(w)},
            }
            doc = json.dumps({f"k{i}": f"v{i}" for i in range(w)})
            return doc, schema

        small_doc, small_schema = build(2_500)
        large_doc, large_schema = build(5_000)
        _assert_linear_pair(
            lambda: tors.repair_json_loads(small_doc, schema=small_schema),
            lambda: tors.repair_json_loads(large_doc, schema=large_schema),
            factor=2,
            label="the wide-schema properties pin",
        )


# --- repair_json: the parser's in-place buffer edits ---------------------------------
#
# The repair parser rewrites its input buffer in place from two heuristics: the
# duplicate-key split (inserts a `{` at the cursor) and the escaped-object
# normalization (replaces the attempted object's span). Both used to move the whole
# tail per edit, so a document made of such fragments cost O(n^2); the gap buffer
# makes an edit cost its own distance. These cells hold that line.


def _duplicate_key_fragments(n: int) -> str:
    return "[{" + '"a":1 "a":1 ' * n + "}]"


def _escaped_object_fragments(n: int) -> str:
    return "[" + '{\"k\":1 ' * n + "]"


class TestRepairJsonBufferEditScaling:
    @pytest.mark.timing
    def test_duplicate_key_splits_stay_linear(self) -> None:
        """25k -> 100k duplicate-key fragments (4x): measured 13ms -> 59ms,
        ratio ~4.4 (linear; ~2.1x per doubling), gate 3.0x per doubling. Each
        fragment inserts one `{`, so with a per-edit tail move the class is
        quadratic (TestRepairDeadline's cell is what bounded it before)."""
        small = _duplicate_key_fragments(25_000)
        large = _duplicate_key_fragments(100_000)
        _assert_linear_pair(
            lambda: tors.repair_json(small, skip_json_loads=True),
            lambda: tors.repair_json(large, skip_json_loads=True),
            factor=4,
            label="the duplicate-key split pin",
        )

    @pytest.mark.timing
    def test_escaped_object_splices_stay_linear(self) -> None:
        """25k -> 100k escaped-object fragments (4x): measured 2.2ms ->
        8.8ms, ratio ~4.0 (linear; ~2.0x per doubling), gate 3.0x per
        doubling. Each fragment replaces its own span, so the splice cost must
        stay proportional to the span, not to what follows it."""
        small = _escaped_object_fragments(25_000)
        large = _escaped_object_fragments(100_000)
        _assert_linear_pair(
            lambda: tors.repair_json(small, skip_json_loads=True),
            lambda: tors.repair_json(large, skip_json_loads=True),
            factor=4,
            label="the escaped-object splice pin",
        )


# --- replace_many: match-dense inputs ----------------------------------------------


class TestReplaceManyMatchDenseScaling:
    @pytest.mark.timing
    def test_match_dense_input_stays_linear(self) -> None:
        """Every position a match (two keys, short values — the
        match-dense time-class shape; the memory expansion class is
        pinned in tests/test_memory_spike_guards.py). 50k ->
        200k keys (4x): measured 3.6ms -> 14.1ms, ratio 3.9 (linear;
        ~1.98x per doubling), gate 3.0x per doubling."""
        replacements = {"a": "x", "b": "yy"}
        small_text = "ab" * 50_000
        large_text = "ab" * 200_000
        _assert_linear_pair(
            lambda: tors.replace_many(small_text, replacements),
            lambda: tors.replace_many(large_text, replacements),
            factor=4,
            label="the match-dense replace_many pin",
        )


# --- CompiledRegex: per-search linearity and the ReDoS shape -----------------------


class TestCompiledRegexScaling:
    @pytest.mark.timing
    def test_match_dense_scan_stays_linear(self) -> None:
        """Every other position a match, 50k -> 200k (4x): replace_all
        measures the Rust match walk without Python tuple/int allocation
        overhead, so the scan stays linear across a 4x step (two doublings,
        gate 9.0x at 3.0x per doubling). Measured 1.0ms -> 4.1ms (ratio ~4.0x,
        ~2.0x per doubling via sqrt(ratio))."""
        compiled = tors.CompiledRegex("a")
        small_text = "ab" * 50_000
        large_text = "ab" * 200_000
        _assert_linear_pair(
            lambda: compiled.replace_all(small_text, "x", max_matches=2_000_000),
            lambda: compiled.replace_all(large_text, "x", max_matches=2_000_000),
            factor=4,
            label="the match-dense CompiledRegex.replace_all pin",
        )

    @pytest.mark.timing
    def test_nested_quantifier_pattern_stays_linear(self) -> None:
        """The ReDoS shape the surface exists for: `(a+)+b` over a run of
        `a`s that never reaches the `b`. A backtracking engine explores an
        exponential number of paths here (Python's `re` did not return on this
        pattern at a few thousand scalars when this cell was written); the Rust
        engine's NFA simulation is O(m * n), so the scan stays linear.
        100k -> 400k scalars (4x): measured 0.03ms -> 0.11ms (ratio ~3.7-3.8x,
        ~1.93-1.95x per doubling via sqrt(ratio) against the 9.0x gate)."""
        compiled = tors.CompiledRegex(r"(a+)+b")
        small_text = "a" * 100_000
        large_text = "a" * 400_000
        assert compiled.is_match(small_text) is False
        assert compiled.is_match(large_text) is False
        _assert_linear_pair(
            lambda: compiled.is_match(small_text),
            lambda: compiled.is_match(large_text),
            factor=4,
            label="the ReDoS-shape CompiledRegex.is_match pin",
        )


# --- documents.to_text: deeply-nested HTML -----------------------------------------


class TestDocumentsDeepHtmlScaling:
    @pytest.mark.timing
    def test_deeply_nested_html_stays_linear(self) -> None:
        """500 -> 2000 nested <div>s (4x): the html engine's nesting
        handling must stay linear in depth (measured ~0.1ms -> ~0.5ms;
        the cell's floor is scheduler noise, so the generous 3.0x gate
        per doubling stands). A depth-tax relapse (per-level rescans)
        measures 4x per doubling."""
        import tors.documents as documents

        def build(depth: int) -> bytes:
            return (
                b"<html><body>"
                + b"<div>" * depth
                + b"payload text here"
                + b"</div>" * depth
                + b"</body></html>"
            )

        small_body = build(500)
        large_body = build(2000)
        _assert_linear_pair(
            lambda: documents.to_text(data=small_body, format="html"),
            lambda: documents.to_text(data=large_body, format="html"),
            factor=4,
            label="the deeply-nested HTML pin",
        )

    @pytest.mark.timing
    def test_backtick_runs_stay_linear(self) -> None:
        """Backtick runs of increasing length, each followed by a letter,
        through the documents Auto/HTML lane. With the near-linear closer
        index (`index_backtick_runs` + binary-search `find_equal_run`),
        per INPUT BYTE the cost is flat
        (~6 us/KB at every size — 0.25ms @ 40KB, 24.9ms @ 4MB).

        ACCOUNTING NOTE (the reason this cell's sizes look odd): the
        increasing-runs shape's input is THETA(runs^2) — the runs sum
        1+2+...+n backtick characters — so doubling the run count
        QUADRUPLES the input (two doublings, allowed 9x at the 3.0x/doubling
        gate; the pre-fix quadratic measured 16.6x for 200 -> 400 runs =
        4x input = 2 doublings, ~4.1x per input doubling). The sizes below
        are 200 -> 400 runs = 40KB -> 160KB, passed to the assert as
        factor=4 (two input doublings, allowed 9x at the gate)."""
        import tors.documents as documents

        def build(runs: int) -> bytes:
            return (
                b"<html><body><p>"
                + b"".join((b"`" * k + b"x") for k in range(1, runs))
                + b"</p></body></html>"
            )

        small_body = build(200)
        large_body = build(400)
        _assert_linear_pair(
            lambda: documents.to_text(data=small_body, format="html"),
            lambda: documents.to_text(data=large_body, format="html"),
            factor=4,
            label="the backtick-run pin",
        )


# --- the retrieval trio at their documented ceilings -------------------------------


def _tokens(n: int) -> str:
    return " ".join(f"w{t % 997}" for t in range(n))


class TestRetrievalCeilingScaling:
    """minhash_signature's documented cost is O(tokens x shingle_size)
    under the token-hash budget (past it: ValueError, pinned
    corpus-side); tf_idf/bm25_rank recompute corpus
    statistics per call, documented as linear in total corpus tokens.
    Each axis is pinned at its ceiling shape."""

    @pytest.mark.timing
    def test_minhash_tokens_axis_stays_linear(self) -> None:
        """20k -> 40k tokens at shingle_size=1000 (2x; both inside the
        2^26 token-hash budget): measured 108ms -> 217ms, ratio 2.0
        (linear), gate 3.0x per doubling. An unbudgeted fillable shingle
        re-hashing the whole window per token grows with the
        PRODUCT of the axes, not either alone."""
        small_text = _tokens(20_000)
        large_text = _tokens(40_000)
        _assert_linear_pair(
            lambda: tors.minhash_signature(small_text, num_perm=8, shingle_size=1000),
            lambda: tors.minhash_signature(large_text, num_perm=8, shingle_size=1000),
            factor=2,
            label="the minhash token-axis pin",
        )

    @pytest.mark.timing
    def test_minhash_shingle_axis_stays_linear(self) -> None:
        """shingle_size 1000 -> 2000 at 20k tokens (2x, both inside the
        budget): measured 107ms -> 206ms, ratio 1.9 (linear), gate 3.0x
        per doubling."""
        text = _tokens(20_000)
        _assert_linear_pair(
            lambda: tors.minhash_signature(text, num_perm=8, shingle_size=1000),
            lambda: tors.minhash_signature(text, num_perm=8, shingle_size=2000),
            factor=2,
            label="the minhash shingle-axis pin",
        )

    @pytest.mark.timing
    def test_tfidf_corpus_axis_stays_linear(self) -> None:
        """100 -> 200 documents x 500 words (2x in total tokens):
        measured 21ms -> 43ms, ratio 2.0, gate 3.0x per doubling."""
        def build(docs: int) -> list[str]:
            return [
                " ".join(f"w{d % 50}_{t % 500}" for t in range(500)) for d in range(docs)
            ]

        small_corpus = build(100)
        large_corpus = build(200)
        _assert_linear_pair(
            lambda: tors.tf_idf(small_corpus),
            lambda: tors.tf_idf(large_corpus),
            factor=2,
            label="the tf_idf corpus-axis pin",
        )

    @pytest.mark.timing
    def test_bm25_corpus_axis_stays_linear(self) -> None:
        """The bm25 twin of the tf_idf pin: measured 12ms -> 26ms for
        100 -> 200 documents x 500 words, ratio 2.1, gate 3.0x per
        doubling."""
        def build(docs: int) -> list[str]:
            return [
                " ".join(f"w{d % 50}_{t % 500}" for t in range(500)) for d in range(docs)
            ]

        small_corpus = build(100)
        large_corpus = build(200)
        _assert_linear_pair(
            lambda: tors.bm25_rank("w0_1 w1_2", small_corpus),
            lambda: tors.bm25_rank("w0_1 w1_2", large_corpus),
            factor=2,
            label="the bm25 corpus-axis pin",
        )


# --- rank_fuse: fusion at scale ------------------------------------------------------


def _fusion_lists(total_entries: int, n_lists: int = 5) -> list[list[str]]:
    """The GIL-release cell's deterministic workload (one shared
    definition, the same no-RNG idiom): n_lists ranked lists whose
    entries are REFERENCES into one shared pool of half the entries;
    distinct string objects built once and reused across lists, the
    realistic fusion shape (the same document retrieved by several
    systems) and the shape whose per-object str hashes are cached, so
    the pin measures the algorithm, not first-hash costs."""
    pool = [f"id_{i}" for i in range(total_entries // 2)]
    per_list = total_entries // n_lists
    return [
        [pool[(j * 7 + i * 3) % len(pool)] for i in range(per_list)]
        for j in range(n_lists)
    ]


class TestRankFusionScaling:
    @pytest.mark.timing
    def test_rank_fuse_stays_linear_in_total_list_length(self) -> None:
        """10k -> 40k total entries across 5 lists (4x; the output is
        bounded by the distinct-id count, here half the entries): the
        dedup walk is one dict op per entry and the detached pass is the
        score sweep plus an O(distinct log distinct) sort, so the whole
        call is linear (up to the sort's log factor) in TOTAL list
        length, the sum across lists, not the longest one, is the cost
        driver, because every entry is walked and voted. Measured
        ~0.60ms -> ~2.50ms, ratio ~4.0-4.2 (~2.0x per doubling), gate
        3.0x per doubling. A per-list rescan of the accumulated id
        table (the quadratic shape) would measure ~4x per doubling
        here. Load robustness (tests/loop_harness.py): the ratio is
        load-independent, so the cell passes on the first clean window
        over up to 3 (first_clean_ratio, samples=3)."""
        small_lists = _fusion_lists(10_000)
        large_lists = _fusion_lists(40_000)

        _assert_linear_pair(
            lambda: tors.rank_fuse(small_lists),
            lambda: tors.rank_fuse(large_lists),
            factor=4,
            label="the rank_fuse scaling pin",
        )

    @pytest.mark.timing
    def test_weighted_rank_fuse_stays_linear_in_total_list_length(self) -> None:
        """The weighted spelling over the same shape as the unweighted
        pin above, at 100k -> 400k total entries across 5 lists (one
        weight per list): both sides time multi-slice memory-bound
        floors at this span, so co-tenant load inflates them together
        and the ratio holds. The weighted pass is the same detach with
        a multiply per vote, so the linear class carries over.
        Measured ~6.5-9.1ms -> ~32-37ms, ratios ~3.9-5.5 per 4x
        (~2.0-2.4x per doubling, ambient load ~13-24; ~6.9-7.3ms ->
        ~38-45ms, ratios ~5.2-6.1 at load ~40-60), gate 3.0x per
        doubling. Load robustness (tests/loop_harness.py): the ratio is
        load-independent, so the cell passes on the first clean window
        over up to 3 (first_clean_ratio, samples=3). A per-list rescan of
        the id table (the quadratic shape) would measure ~4x per
        doubling here."""
        weights = [2.0, 1.0, 1.0, 1.0, 0.5]
        small_lists = _fusion_lists(100_000)
        large_lists = _fusion_lists(400_000)

        _assert_linear_pair(
            lambda: tors.rank_fuse(small_lists, weights=weights),
            lambda: tors.rank_fuse(large_lists, weights=weights),
            factor=4,
            label="the weighted rank_fuse scaling pin",
        )

    @pytest.mark.timing
    def test_ndcg_at_k_stays_linear_in_ranking_length(self) -> None:
        """200k -> 800k ranked ids (4x; the relevant set scales with
        it): the membership walk is a constant number of set ops per
        id, the detached arithmetic tail is O(n), gate 3.0x per
        doubling. Sized for cache symmetry: at 100k -> 400k the 100k
        side stayed cache-resident (~4.3ms) while the 400k side
        spilled into the memory-bandwidth-bound band (~26ms), so the
        quiet ratio already read ~5.9 and co-tenant load -- which
        inflates the spilling side harder -- carried it to ~6.5 median
        (~6.9 worst) against the 9x gate; at 200k -> 800k both sides
        spill (measured quiet: ~10.4-12.2ms -> ~60-68ms, ratios
        ~4.9-6.1, ~2.2-2.5x per doubling) and inflate together, so the
        ratio holds ~5.3-6.3 under the same load. Load robustness
        (tests/loop_harness.py): at this span the ratio is close
        enough to load-independent that the cell passes on the first
        clean window over up to 3 (first_clean_ratio, samples=3). The
        quadratic red side
        (~16x per 4x) still fails the 9x gate by far."""
        small_ranked = [f"id_{i}" for i in range(200_000)]
        small_relevant = {small_ranked[i] for i in range(0, 200_000, 3)}
        large_ranked = [f"id_{i}" for i in range(800_000)]
        large_relevant = {large_ranked[i] for i in range(0, 800_000, 3)}

        _assert_linear_pair(
            lambda: tors.ndcg_at_k(small_ranked, small_relevant),
            lambda: tors.ndcg_at_k(large_ranked, large_relevant),
            factor=4,
            label="the ndcg_at_k scaling pin",
        )


# --- score_fuse: fusion at scale -----------------------------------------------------


def _scored_lists(total_entries: int, n_lists: int = 5) -> list:
    """The rank_fuse pin's shared-pool workload, extended to (id, score)
    pairs: n_lists scored lists over one shared id space (half the
    entries distinct, str objects built once and reused across lists so
    the per-object str hashes are cached), scores a pure function of the
    position."""
    pool = [f"id_{i}" for i in range(total_entries // 2)]
    per_list = total_entries // n_lists
    return [
        [(pool[(j * 7 + i * 3) % len(pool)], ((i * 37) % 100) / 100.0) for i in range(per_list)]
        for j in range(n_lists)
    ]


class TestScoreFusionScaling:
    @pytest.mark.timing
    def test_score_fuse_stays_linear_in_total_entries(self) -> None:
        """10k -> 40k total entries across 5 lists (4x; the output is
        bounded by the distinct-id count, here half the entries), all
        three methods: the pair walk is one dict op + one score
        extraction per entry, the detached pass is the per-list min-max
        + weighted accumulation + the MNZ counts + an O(distinct log
        distinct) sort, so the whole call is linear (up to the sort's
        log factor) in TOTAL entries, rank_fuse's own pin's class
        (borda's vote is one divide per entry, the same linear class).
        Measured ~0.71-0.87ms -> ~2.9-3.6ms across the methods, ratios
        ~3.9-4.8 (~2.0-2.2x per doubling), gate 3.0x per doubling. A
        per-list rescan of the id table (the quadratic shape) would
        measure ~4x per doubling here. Load robustness
        (tests/loop_harness.py): the ratio is load-independent, so the
        cell passes on the first clean window over up to 3
        (first_clean_ratio, samples=3)."""
        small_lists = _scored_lists(10_000)
        large_lists = _scored_lists(40_000)

        def measure() -> list[float]:
            cpus: list[float] = []
            for m in ("combmnz", "borda", "linear"):
                small_ms, large_ms = min_thread_cpu_pair_ms(
                    lambda m=m: tors.score_fuse(small_lists, method=m),
                    lambda m=m: tors.score_fuse(large_lists, method=m),
                )
                cpus.extend([small_ms, large_ms])
            return cpus

        def check(pair: Sequence[float]) -> None:
            _assert_linear_per_doubling(pair[0], pair[1], 4, LINEAR_GATE_PER_DOUBLING)

        first_clean_ratio(measure, check, samples=3, label="the score_fuse scaling pin")


# --- ground_sentences / grounding_coverage: the grounding batch -------------
#
# ground_sentences' documented cost is O(sentences x rouge_w DP): the total
# DP work is |Q| x N (N = the text's tokens, capped at 16384), linear in the
# text at a bounded query width. grounding_coverage's documented cost is the
# classic O(|S| x |T|) weighted-LCS DP (its own docs): time grows with the
# PRODUCT of the operands, memory is O(max(|S|, |T|)) DP scratch (four
# reused row buffers plus a min-sized shaping table, never an n*m matrix),
# the product axis is pinned at its documented 4x-per-doubling
# band, the one-sided axis (doubling one operand only) at the linear gate.


# The one-sided coverage cell's own per-doubling allowance (see the cell):
# the linear class is 2x per doubling and a quadratic-in-query fill is 4x.
# 3.0 per doubling sits above the linear class and below the quadratic at
# the wider 16x span: over four doublings it allows 81x, while the quadratic
# measures 256x, so the cell still convicts the regression it names even when
# a loaded box's per-cell cache/frequency dilation inflates the large side by
# several times (5.1x headroom on a quiet box, 3.2x below the quadratic).
COVERAGE_ONE_SIDED_GATE_PER_DOUBLING = 3.0


class TestGroundingBatchScaling:
    @pytest.mark.timing
    def test_ground_sentences_stays_linear_in_the_text(self) -> None:
        """32k -> 64k tokens (2x): measured ~5.5ms -> ~11ms, ratios ~2.0
        (linear), gate 3.0x per doubling. A per-sentence rescan of
        the token stream (the quadratic shape) measures ~4x per doubling
        here. Recalibrated (was 8k -> 16k): at those sizes the small
        side timed a sub-scheduler-slice ~1.4-3.4ms floor that kept its
        clean window under co-tenant load while the large side's draws
        all hit bursts (the ratio read 3.45x against the 3.0x gate, the
        test_chunk_text_overlap_scaling.py sub-slice skew); both sides
        now time multi-slice CPU spans that inflate together. Load
        robustness (tests/loop_harness.py): a real per-sentence rescan holds
        the ratio in every measurement window, so the cell passes on the
        first clean window over up to 3."""
        small_text = ("Word. " * (32_000 // 2))[:-1]
        large_text = ("Word. " * (64_000 // 2))[:-1]

        def measure() -> tuple[float, float]:
            return min_thread_cpu_pair_ms(
                lambda: tors.ground_sentences(small_text, "word"),
                lambda: tors.ground_sentences(large_text, "word"),
            )

        def check(cpus: tuple[float, float]) -> None:
            small, large = cpus
            _assert_linear_per_doubling(small, large, 2, LINEAR_GATE_PER_DOUBLING)

        first_clean_ratio(measure, check, samples=3, label="the ground_sentences scaling pin")

    @pytest.mark.timing
    def test_coverage_one_sided_doubling_stays_linear(self) -> None:
        """Sixteen-tupling the query (the candidate stream, 500 -> 8k tokens,
        both operands under the 16k cap) at a fixed 8k-token source: the DP's
        cell count is the product |S| x |T|, so the class is linear in the
        query and the span doubles four times. The old 4x span read 3.4-4.2x
        quiet, but 15-18x on the saturated timing lane against a 6.76x gate:
        calling-thread CPU excludes descheduling, yet the long single draw's
        CPU time still inflated up to ~4.6x relative to the repeated short
        side under co-tenant cache/frequency/core-placement pressure.

        The wider span and 3.0-per-doubling allowance separate linear from
        quadratic enough to absorb that measured dilation: here the linear
        class reads 16x on a quiet box and up to ~5x dilation still stays
        under the 81x allowance, while a quadratic-in-query fill
        (per-query-token rescan of the DP, 4x per doubling = 256x over the
        span) still fails by 3.2x. The red side is pinned by
        ``test_the_coverage_one_sided_gate_convicts_a_quadratic_in_query_fill``."""
        source = "word " * 8_000
        small_query = "word " * 500
        large_query = "word " * 8_000

        def measure() -> tuple[float, float]:
            return min_thread_cpu_pair_ms(
                lambda: tors.grounding_coverage(source, small_query),
                lambda: tors.grounding_coverage(source, large_query),
            )

        def check(cpus: tuple[float, float]) -> None:
            small, large = cpus
            _assert_linear_per_doubling(
                small, large, 16, COVERAGE_ONE_SIDED_GATE_PER_DOUBLING
            )

        # Calling-thread CPU excludes runner descheduling; the wider gate
        # absorbs cache/frequency dilation, so a clean window is normally the
        # first. A stable dirty regression still fails all three windows.
        first_clean_ratio(
            measure,
            check,
            samples=3,
            label="the coverage one-sided scaling pin",
            unit="ms CPU",
        )

    @pytest.mark.timing
    def test_the_coverage_one_sided_gate_convicts_a_quadratic_in_query_fill(self) -> None:
        """The one-sided coverage cell's gate, judged on a real workload of
        the class it must reject at the cell's own 16x span: a fill that
        rescans the whole query once per query token (4x per doubling = 256x
        over 16x) trips the 81x gate, so the cell convicts a quadratic-in-query
        regression rather than relying on suite-order heap inflation to carry
        a reading past a looser allowance. Timed with thread CPU
        (``min_thread_cpu_ms``) through ``first_clean_ratio`` so ambient CPU
        load cannot skew this pure-Python workload into a false pass or an
        unjudgeable-spread excuse."""

        def quadratic_in_query(query: str) -> float:
            """One full query scan per query token: the quadratic class."""
            return float(sum(query.count(token) for token in query.split()))

        small_query = "word " * 400
        large_query = "word " * 6_400

        def measure() -> tuple[float, float]:
            return (
                min_thread_cpu_ms(quadratic_in_query, small_query),
                min_thread_cpu_ms(quadratic_in_query, large_query),
            )

        def check(cpus: tuple[float, float]) -> None:
            small, large = cpus
            _assert_linear_per_doubling(
                small, large, 16, COVERAGE_ONE_SIDED_GATE_PER_DOUBLING
            )

        with pytest.raises(AssertionError, match="grew superlinear"):
            first_clean_ratio(
                measure,
                check,
                samples=3,
                label="the coverage one-sided quadratic conviction",
                unit="ms CPU",
            )

    @pytest.mark.timing
    def test_coverage_two_sided_doubling_stays_at_the_product(self) -> None:
        """Sixteen-tupling the operands (500 -> 8k tokens each, 256x the DP
        cells; both ends stay under the 16k token cap): the documented
        quadratic-product class, pinned at 6.0x per doubling (1296x over the
        span) so an accidental CUBIC formulation (per-cell reallocation, an
        n·m matrix, 8x per doubling = 4096x over the span) blows through. The
        loaded timing lane's dilation of the long draw (~2.3x measured: the
        old 4x-cell span read 36-38x against its 36x gate) leaves the
        quadratic at ~590x, with ~2.2x margin under the 1296x allowance and
        ~3.2x margin below the cubic's quiet 4096x. Calling-thread CPU via
        ``min_thread_cpu_pair_ms`` excludes
        runner descheduling; ``first_clean_ratio`` retries over up to 3
        windows."""
        small_full = "word " * 500
        small_src = small_full
        large_full = "word " * 8_000
        large_src = large_full

        def measure() -> tuple[float, float]:
            return min_thread_cpu_pair_ms(
                lambda: tors.grounding_coverage(small_src, small_full),
                lambda: tors.grounding_coverage(large_src, large_full),
            )

        def check(cpus: tuple[float, float]) -> None:
            small, large = cpus
            _assert_linear_per_doubling(small, large, 16, 6.0)

        first_clean_ratio(
            measure,
            check,
            samples=3,
            label="the coverage two-sided scaling pin",
            unit="ms CPU",
        )

    @pytest.mark.timing
    def test_capped_text_tokenization_does_not_walk_the_unread_tail(self) -> None:
        """A non-matching query makes `highlight` tokenize the text at the
        16,384-token cap and return before lazy sentence segmentation, so
        this cell times tokenization alone. The small fixture is ~2x the cap
        and the large one ~64x (a 32x input span): capped work is constant,
        measured 0.92-1.05x over ten pairs. A regression that keeps walking
        the unread tail while suppressing emission and folding scales with
        the input: the capped pass's common tokenize/fold cost shrinks the
        observed ratio below the raw 32x span, to ~12.7-13.2x (Latin) and
        ~24.9-26.2x (CJK). The 3.0x gate keeps ~3x headroom over the measured
        band and stays far below those lost-cap ratios; caller thread CPU
        and `first_clean_ratio` keep the ratio load-robust."""
        max_text_tokens = 16_384
        gate = 3.0
        fixtures = []
        for label, unit in (("latin", "word "), ("cjk", "日本語 ")):
            small = unit * (2 * max_text_tokens + 7)
            large = unit * (64 * max_text_tokens + 7)
            for text in (small, large):
                out = tors.highlight("needle", text, max_snippets=1, max_chars=400)
                assert out == {"snippets": [], "score": 0.0}, f"{label}: fixture must not match"
            fixtures.append((small, large))

        def measure() -> list[float]:
            cpus: list[float] = []
            for small, large in fixtures:
                cpus.extend(
                    min_thread_cpu_pair_ms(
                        lambda text=small: tors.highlight(
                            "needle", text, max_snippets=1, max_chars=400
                        ),
                        lambda text=large: tors.highlight(
                            "needle", text, max_snippets=1, max_chars=400
                        ),
                    )
                )
            return cpus

        def check(cpus: Sequence[float]) -> None:
            small, large = cpus
            assert large < gate * small, (
                f"capped text tokenization scanned the unread tail: "
                f"{small:.3f}ms -> {large:.3f}ms CPU "
                f"({large / small:.2f}x, allowed {gate:.1f}x)"
            )

        first_clean_ratio(
            measure,
            check,
            samples=3,
            label="the capped grounding text tokenizer",
            unit="ms CPU",
        )

    @pytest.mark.timing
    def test_capped_query_tokenization_does_not_walk_the_unread_tail(self) -> None:
        """The query cap is independent of the text cap: small (~2x) and
        large (~64x) over-cap Latin and CJK queries score the same tiny text
        through `ground_sentences`, so the text side is constant and caller
        thread CPU times query tokenization. Capped work is constant, measured
        0.92-1.05x over ten pairs. A regression that keeps walking the unread
        query tail while suppressing emission and folding scales with the
        query: the common capped tokenize/fold cost shrinks the observed ratio
        below the raw 32x span, to ~12.0-13.1x (Latin) and ~23.3-23.5x (CJK).
        The 3.0x gate keeps ~3x headroom over the measured band and stays far
        below those lost-cap ratios; caller thread CPU and `first_clean_ratio`
        keep the ratio load-robust."""
        max_query_tokens = 128
        gate = 3.0
        fixtures = []
        for label, unit, text in (
            ("latin", "alpha ", "alpha alpha"),
            ("cjk", "日本語 ", "日本語"),
        ):
            small = unit * (2 * max_query_tokens + 3)
            large = unit * (64 * max_query_tokens + 3)
            small_out = tors.ground_sentences(text, small)
            large_out = tors.ground_sentences(text, large)
            assert small_out == large_out, f"{label}: capped query output changed"
            assert small_out["sentences"] and small_out["score"] > 0.0, (
                f"{label}: fixture must score"
            )
            fixtures.append((text, small, large))

        def measure() -> list[float]:
            cpus: list[float] = []
            for text, small, large in fixtures:
                cpus.extend(
                    min_thread_cpu_pair_ms(
                        lambda query=small, text=text: tors.ground_sentences(text, query),
                        lambda query=large, text=text: tors.ground_sentences(text, query),
                    )
                )
            return cpus

        def check(cpus: Sequence[float]) -> None:
            small, large = cpus
            assert large < gate * small, (
                f"capped query tokenization scanned the unread tail: "
                f"{small:.3f}ms -> {large:.3f}ms CPU "
                f"({large / small:.2f}x, allowed {gate:.1f}x)"
            )

        first_clean_ratio(
            measure,
            check,
            samples=3,
            label="the capped grounding query tokenizer",
            unit="ms CPU",
        )


# --- dedup_near_dup: the documented pair-sweep cost class -------------------------
#
# The near-dup dedup holds no index ACROSS calls (docs/design.md's
# small-candidate-set scope: no LSH banding table, every call from
# scratch). The simhash and minhash methods score every pair; the shingle
# method runs an exact in-call prefix filter over sorted shingle vectors,
# linear on a disjoint corpus and degrading to the same O(n^2) wall when
# pairs share prefix shingles. The pin here holds that documented cost
# CLASS: nothing WORSE than quadratic, with an explicit absolute
# calling-thread CPU budget for the documented candidate-set size.


def _dedup_corpus(n: int) -> list:
    # Fingerprint-distinct documents (disjoint vocabulary per row) so the
    # simhash/minhash sweeps accumulate kept representatives and walk the
    # full pair ladder instead of exiting every check on the first one (the
    # shingle method's prefix filter skips these rows without scoring a
    # pair at all).
    return [" ".join(f"tok{i}_{j}" for j in range(40)) for i in range(n)]


def _assert_quadratic_per_doubling(
    small_ms: float, large_ms: float, factor: int, gate: float
) -> None:
    """The quadratic-class gate: cost may grow up to `gate` per doubling
    (4.0 is the quadratic bound itself; the gate sits above it for
    measurement noise, while any cubic shape blows through)."""
    import math

    doublings = math.log2(factor)
    allowed = gate**doublings
    assert large_ms < allowed * small_ms, (
        f"cost grew {small_ms:.2f}ms -> {large_ms:.2f}ms for a {factor}x input "
        f"({large_ms / small_ms:.2f}x, allowed {allowed:.1f}x at {gate:.1f}x per "
        "doubling): the sweep grew worse than its documented quadratic class"
    )


class TestFuzzyAlignScaling:
    @pytest.mark.timing
    def test_fuzzy_align_tokens_stays_linear_in_the_haystack(self) -> None:
        """25k -> 100k haystack tokens (4x) at a fixed 64-token query:
        the full semi-global Sellers DP is O(m * n), so fixed m makes the
        call linear in haystack token count. Measured ~7.5ms -> ~30ms process
        CPU, ratios ~4.0 against the 9.0x allowance (3.0x per doubling). The
        only alignable span is at the end, with one hard-mismatch substitution
        in its middle, so the DP crosses the whole haystack. The exact result
        assertion prevents an immediate ``None`` return from passing as a
        cheap measurement. A per-column rescan of the haystack prefix (the
        quadratic-in-haystack shape) would measure ~4x per doubling here."""
        query = [f"q{i:03d}" for i in range(64)]

        def haystack(size: int) -> list[str]:
            tokens = [f"h{i:06d}" for i in range(size)]
            tokens[-64:] = query
            tokens[-32] = "mismatch"
            return tokens

        small_haystack = haystack(25_000)
        large_haystack = haystack(100_000)

        def align(tokens: list[str]) -> None:
            alignment = tors.fuzzy_align_tokens(query, tokens, token_threshold=1.0)
            assert alignment is not None
            assert (alignment["start"], alignment["end"], alignment["cost"]) == (
                len(tokens) - len(query),
                len(tokens),
                1.0,
            )
            assert alignment["score"] == 63 / 64

        _assert_process_cpu_growth(
            lambda: align(small_haystack),
            lambda: align(large_haystack),
            factor=4,
            label="the fuzzy_align_tokens haystack scaling pin",
        )


class TestDedupNearDupPairSweepScaling:
    @pytest.mark.timing
    def test_pair_sweep_stays_within_the_quadratic_class(self) -> None:
        """1k -> 4k documents (4x, fingerprint-distinct, simhash method):
        measured 14ms -> 74ms, ratio 5.3 (the linear fingerprint pass
        dilutes the quadratic sweep at these sizes; 4x input means 16x
        pair checks at full quadratic), gate 4.5x per doubling -- the
        quadratic bound 4.0 plus measurement margin, far under any
        cubic's 64x."""
        small_corpus = _dedup_corpus(1_000)
        large_corpus = _dedup_corpus(4_000)

        def measure() -> tuple[float, float]:
            return min_thread_cpu_pair_ms(
                lambda: tors.dedup_near_dup(small_corpus),
                lambda: tors.dedup_near_dup(large_corpus),
            )

        def check(cpus: tuple[float, float]) -> None:
            _assert_quadratic_per_doubling(cpus[0], cpus[1], 4, 4.5)

        first_clean_ratio(measure, check, samples=3, label="the dedup pair-sweep class pin")

    @pytest.mark.timing
    def test_documented_candidate_set_has_an_explicit_cpu_budget(self) -> None:
        """The budget pin, absolute, not relative: the documented
        small-candidate-set shape (1k documents, the size the API docs
        name as the comfortable ceiling) must complete in well under a
        second for every method. On this disjoint-vocabulary corpus the
        measured calling-thread CPU is ~6ms (simhash), ~9ms (the shingle
        method's exact in-call prefix filter, its linear case), and ~19ms
        (minhash); 2.0s is two orders of magnitude over the slowest and
        still an honest 'sub-second-scale call' contract, so a regression
        past it is a defect, not noise. Thread CPU rather than wall keeps
        runner descheduling out of the absolute budget."""
        corpus = _dedup_corpus(1_000)
        assert min_thread_cpu_ms(
            lambda: tors.dedup_near_dup(corpus, method="simhash"), samples=5
        ) < 2_000.0
        assert min_thread_cpu_ms(
            lambda: tors.dedup_near_dup(corpus, method="shingle"), samples=5
        ) < 2_000.0
        assert min_thread_cpu_ms(
            lambda: tors.dedup_near_dup(corpus, method="minhash"), samples=5
        ) < 2_000.0


# --- scrub_secrets: token-dense logs + dense-class-run floods ------------------------
#
# The secret-token grammars are prefix + length classes walked in one
# pass; the linearity invariant is that every failed candidate's walk
# stays inside the glue class, where no later anchor can sit. Two
# shapes pin it: token-dense log lines (the corpus shape, six grammar
# heads per unit), and the adversarial dense-class-run flood (repeated
# "AKIA" heads inside one long [0-9A-Z] run, where a failed exact-width
# walk must never force a rescan).


def _secrets_log_corpus(n: int) -> str:
    # Full-shape vendor tokens assembled at runtime (push protection
    # scans the pushed blobs for the contiguous shape).
    aws = "AKIA" "B2C4E6G8H1J3K5M9"
    stripe_live = "sk_live_" "4eC39HqLyjWDarjtT1zdp7dc"
    gh = "ghp_" "aB3xY9kL2mN5pQ7rS4tU8vW1xY6zA0bC3dEF"
    unit = (
        f"INFO deploy worker key={aws} accepted\n"
        "WARN slack api xox" "b-123456789012-1234567890123-abcdefghijklmnop rate\n"
        f"ERR stripe charge failed key={stripe_live} retry\n"
        f"INFO github webhook token {gh} ok\n"
        "INFO git sha 0123456789abcdef0123456789abcdef01234567 checked\n"
    )
    return unit * (n // len(unit) + 1)


def _aws_head_flood(n: int) -> str:
    # n/4 "AKIA" heads inside one long uppercase run: every head is a
    # failed exact-width candidate (no head's tail is exactly 16), the
    # shape that would go quadratic on a rescan.
    return "AKIA" * (n // 4) + "B2C4E6G8H1J3K5M9"


class TestScrubSecretsScaling:
    @pytest.mark.timing
    def test_token_dense_log_corpus_stays_linear(self) -> None:
        """25k -> 100k bytes of token-dense log lines (4x): the six
        grammar heads walk every byte, every unit fires. Measured
        0.12ms -> 0.48ms, ratio 3.90 (linear; ~1.96x per doubling),
        gate 3.0x per doubling."""
        small_text = _secrets_log_corpus(25_000)
        large_text = _secrets_log_corpus(100_000)
        _assert_linear_pair(
            lambda: tors.scrub_secrets(small_text),
            lambda: tors.scrub_secrets(large_text),
            factor=4,
            label="the token-dense log corpus pin",
        )

    @pytest.mark.timing
    def test_dense_class_run_flood_stays_linear(self) -> None:
        """The adversarial shape: 100k -> 400k repeated "AKIA" heads in
        one long [0-9A-Z] run (every head a failed exact-width
        candidate). The failed-walk disjointness invariant keeps it
        linear -- measured 0.71ms -> 2.88ms, ratio 4.08 (~2.04x per
        doubling), gate 3.0x per doubling; a rescan is ~4x per doubling
        and trips it."""
        small_text = _aws_head_flood(100_000)
        large_text = _aws_head_flood(400_000)
        _assert_linear_pair(
            lambda: tors.scrub_secrets(small_text),
            lambda: tors.scrub_secrets(large_text),
            factor=4,
            label="the dense-class AWS-head flood pin",
        )

# --- lsh_candidates: the documented linear banding pass ----------------------------
#
# The banding pass is one sweep: O(n * num_perm) band hashing plus pair
# emission ONLY inside shared buckets (O(output) -- nothing is quadratic
# in the bucket sizes beyond the pairs they contribute, the
# output-sensitive contract docs/api.md states). The pins hold that
# class on both axes: linear in n at a fixed shape, linear in the band
# count at a fixed num_perm (the shape axis a caller tunes through the
# S-curve).


def _lsh_signatures(n: int, num_perm: int = 64) -> list:
    # Signature-DISTINCT random u64 signatures: no bucket sharing, so the
    # pass runs its full hashing sweep and emits (almost) no pairs -- the
    # hashing cost is what is under test, not the marshalling.
    import random

    rng = random.Random(20260924)
    return [[rng.getrandbits(64) for _ in range(num_perm)] for _ in range(n)]


class TestLshCandidatesScaling:
    @pytest.mark.timing
    def test_stays_linear_in_the_signature_count(self) -> None:
        """10k -> 20k signatures (2x, bands=16/rows=4 fixed, distinct
        signatures): the hashing sweep is linear in n, measured ~2.1x,
        gate 3.0x per doubling (a quadratic pairing pass over non-sharing
        buckets would be nowhere near this gate)."""
        small_sigs, large_sigs = _lsh_signatures(10_000), _lsh_signatures(20_000)
        _assert_linear_pair(
            lambda: tors.lsh_candidates(small_sigs, bands=16, rows=4),
            lambda: tors.lsh_candidates(large_sigs, bands=16, rows=4),
            factor=2,
            label="the lsh_candidates signature-count pin",
        )

    @pytest.mark.timing
    def test_stays_linear_in_the_band_count(self) -> None:
        """Fixed 10k signatures at num_perm=64, bands 8 -> 16 (rows 8 ->
        4, so every row is hashed exactly once either way and the bucket
        tables double): measured ~2.1x, gate 3.0x per doubling."""
        sigs = _lsh_signatures(10_000, num_perm=64)
        _assert_linear_pair(
            lambda: tors.lsh_candidates(sigs, bands=8, rows=8),
            lambda: tors.lsh_candidates(sigs, bands=16, rows=4),
            factor=2,
            label="the lsh_candidates band-count pin",
        )

    @pytest.mark.timing
    def test_documented_corpus_shape_has_an_explicit_cpu_budget(self) -> None:
        """The budget pin, absolute, not relative: the documented
        corpus-scale shape (20k signatures x 128 rows, bands=32/rows=4)
        must complete in well under a second -- measured ~125ms of
        calling-thread CPU (hashing plus the Python signature extraction).
        1.0s is ~8x the measured band and still pins the 'one fast pass'
        contract; a regression past it is a defect, not noise. Thread CPU
        rather than wall keeps runner descheduling out of the absolute
        budget (a loaded runner previously pushed the 5-sample wall
        minimum past 1.2s with unchanged work)."""
        sigs = _lsh_signatures(20_000, num_perm=128)
        assert min_thread_cpu_ms(
            lambda: tors.lsh_candidates(sigs, bands=32, rows=4), samples=5
        ) < 1_000.0
# --- minhash: the SuperMinHash and weighted (ICWS) engines --------------------------
#
# The two literature engines behind minhash_signature's method= knob and the
# weighted_minhash_signature surface: both sweep distinct shingles/tokens
# times num_perm, so the adversarial shape is the distinct-rich corpus (every
# token unique -- the shape where the count/sweep work is full-size, the
# minhash TestPerformanceSanity._distinct_rich discipline).


def _distinct_rich_text(n: int) -> str:
    return " ".join(f"tok{i:06d}" for i in range(n))


class TestMinhashEngineScaling:
    @pytest.mark.timing
    def test_superminhash_stays_linear_in_tokens(self) -> None:
        """Distinct-rich 20k -> 80k tokens (4x) at num_perm=128: the
        SuperMinHash sweep is O(distinct * expected-loop-depth), the
        paper's O(n + m log^2 m) amortized shape, measured ~3.7x, gate
        3.0x per doubling (9x at 4x input)."""
        small_text, large_text = _distinct_rich_text(20_000), _distinct_rich_text(80_000)
        _assert_linear_pair(
            lambda: tors.minhash_signature(
                small_text, num_perm=128, method="superminhash"
            ),
            lambda: tors.minhash_signature(
                large_text, num_perm=128, method="superminhash"
            ),
            factor=4,
            label="the SuperMinHash token pin",
        )

    @pytest.mark.timing
    def test_weighted_icws_stays_linear_in_tokens(self) -> None:
        """Distinct-rich 20k -> 80k tokens (4x) at num_perm=128: the count
        walk is O(tokens) and the ICWS sweep O(distinct * num_perm),
        measured ~3.9x, gate 3.0x per doubling."""
        small_text, large_text = _distinct_rich_text(20_000), _distinct_rich_text(80_000)
        _assert_linear_pair(
            lambda: tors.weighted_minhash_signature(small_text, num_perm=128),
            lambda: tors.weighted_minhash_signature(large_text, num_perm=128),
            factor=4,
            label="the weighted ICWS token pin",
        )


# --- chunk_quality: the sentence/chunk boundary sweep -------------------------------
#
# The quality pass over the chunk family's own output: integrity counts
# per-sentence boundary crossings over a SORTED boundary set (a binary
# search pair per sentence), cohesion finds each chunk's contained
# sentences by a binary-search pair into the sorted segmentation --
# O((S + C) log(S + C)). The first cut scanned every chunk per sentence
# and every sentence per chunk (O(S * C)): measured 802ms -> 6530ms for
# a 3x input at document scale (8.1x; a second box measured the
# same shape 355ms -> 2956ms, 8.3x).


class TestChunkQualityScanScaling:
    @pytest.mark.timing
    def test_the_sentence_chunk_sweep_stays_linear(self) -> None:
        """~19k -> ~58k chunks over ~0.9 -> ~2.7 MB (3x input), the
        family's own output at document scale: the sweep
        is one boundary sort plus a binary-search pair per sentence and
        per chunk, so a 3x input measures ~3x (the old O(S*C) scans
        measured 8.1x here, 355ms -> 2956ms on a second box). The
        gate is this axis's own 3.5x-per-3x band -- a linear sweep sits
        ~10% under it on a quiet box while a quadratic's 8x+ blows
        through; the ratio is load-independent, so the cell passes on
        the first clean window over up to 3 (first_clean_ratio)."""
        small_text = "The oil sample read fine. " * 35_000
        small_chunks = tors.chunk_text(small_text, 50)
        large_text = "The oil sample read fine. " * 105_000
        large_chunks = tors.chunk_text(large_text, 50)

        def measure() -> tuple[float, float]:
            return min_thread_cpu_pair_ms(
                lambda: tors.chunk_quality(small_chunks, small_text),
                lambda: tors.chunk_quality(large_chunks, large_text),
            )

        def check(cpus: tuple[float, float]) -> None:
            small, large = cpus
            assert large < 3.5 * small, (
                f"cost grew {small:.2f}ms -> {large:.2f}ms for a 3x input "
                f"({large / small:.2f}x, allowed 3.5x): the sentence/chunk "
                "scans grew superlinear"
            )

        first_clean_ratio(measure, check, samples=3, label="the chunk_quality sweep pin")


# --- CompiledRedactor + fold: the 1/2/4/8 MiB adversarial sweeps --------------------
#
# The v0.19.0 redaction engine's whole contract is "strictly O(n) for every
# compiled spec" (docs/design.md, docs/api.md), and `fold_with_offsets` is one
# pass per mode (the NFKC mode is the per-scalar-work one, so it carries the
# sweep). These cells sweep 1 -> 2 -> 4 -> 8 MiB of the shapes
# that make a scanner go superlinear, checking the growth ratio at EVERY
# doubling rather than at one endpoint (a mixed path that is quadratic in one
# stretch and flat elsewhere can hide from a single two-point ratio).
#
# The shapes, one per defect class the engine's own docs name:
#   - a `context` rule whose trigger fires every 35 bytes with the FULL 32-byte
#     separator budget spent behind each one and then a value too short to
#     match (the `max_sep_bytes` near-miss walk);
#   - a `kv` rule over a pure `=`/`:` delimiter flood (the backward key read);
#   - a `prefix` rule whose marker fires at every clean boundary with no tail
#     (the failed-candidate class);
#   - `secret:pem_key_truncated` over dense `BEGIN` markers with no `END`
#     (the fused truncated-PEM lane, which must redact through EOF in one
#     pass);
#   - the consumer-shaped four-rule spec over the log corpus (the integration
#     shape);
#   - `fold_with_offsets(mode="nfkc_invisible")` over decorated text (the
#     per-scalar NFKC rewrite plus the offset vector).
#
# The consumer cell is also the regression pin for the `non_ws_delim` run
# walk: `RunMemo` re-derived its `&str` with `str::from_utf8(bytes)` per call,
# re-validating the whole buffer at every candidate start. A bare context rule
# measured 72.3ms -> 279.3ms -> 1104.9ms at 1/2/4 MiB, and this cell's red run
# measured 89.2ms -> 345.0ms at 1/2 MiB (3.87x per doubling) with the old body
# restored; both are ~2.0x now.
#
# The `max_chars` bomb is its own cell: the abort is constant work (the cap is
# reached inside the expansion loop's first few scalars), so a growth ratio is
# not the signal; the signal is that an 8 MiB U+FDFA bomb never materializes.


class TestCompiledRedactorScaling:
    @pytest.mark.timing
    def test_matched_labels_scans_each_distinct_label_once_and_stays_linear(self) -> None:
        """A classification that fires nothing is the worst case: every rule
        sweeps the whole input once, with no span list, no per-match sort and
        no allocation per label, so its cost stays linear in the text.

        The 16 rules carry 16 distinct labels whose prefixes never appear, so
        the scan cannot stop early and the cell measures the full sweep.
        Measured on the dev box over the judged 2 -> 4 MiB pair: 0.74ms ->
        1.49ms (2.0x, the linear band)."""
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.prefix(
                    f"r{index}", [f"never-{index}-"], min_tail=4, label=f"kind-{index}"
                )
                for index in range(16)
            ]
        )
        assert redactor.matched_labels("x") == []
        _assert_linear_sweep(
            lambda size: _sized("x", size),
            redactor.matched_labels,
            sizes=(2, 4, 8),
        )

    @pytest.mark.timing
    def test_context_near_miss_separator_flood_stays_linear(self) -> None:
        """A `context` trigger every 35 bytes, each followed by the FULL
        32-byte separator budget (spaces, all in `sep_chars`) and then a value
        too short to satisfy the segment: every candidate spends the whole
        `max_sep_bytes` walk and then fails, and no rule ever fires (the scrub
        is the identity). Measured 0.32 -> 0.64 -> 1.26 -> 2.49ms at
        1/2/4/8 MiB (1.99x, 1.96x, 1.98x per doubling)."""
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.context(
                    "trigger",
                    ["dob"],
                    [tors.Seg.run("non_ws_delim", min=8)],
                    sep_chars=" \t:#-.",
                    max_sep_bytes=32,
                )
            ]
        )
        _assert_linear_sweep(
            lambda size: _sized("dob" + " " * 32 + "x", size),
            redactor.scrub,
        )

    @pytest.mark.timing
    def test_kv_delimiter_flood_stays_linear(self) -> None:
        """A pure `=`/`:` flood with no key: every delimiter is read backwards
        at most a key's length. Measured 4.81 -> 9.40 -> 19.28 -> 40.48ms at
        1/2/4/8 MiB (1.95x, 2.05x, 2.10x per doubling)."""
        redactor = tors.CompiledRedactor(
            [tors.Rule.kv("creds", ["password", "api_key", "client_secret"], anchors=[])]
        )
        _assert_linear_sweep(
            lambda size: _sized("=:", size),
            redactor.scrub,
        )

    @pytest.mark.timing
    def test_kv_suffix_lookup_does_not_rescan_an_impossible_key_window(self) -> None:
        """A suffix lookup must not canonicalize a longest-key-sized window
        when no registered key ends with the byte before the delimiter.

        Both the key and the delimiter run double below. The input doubles,
        while rereading that window at every delimiter quadruples the work.
        The registered key ends in `b`, which occurs nowhere before the
        delimiters, so every one of those windows is impossible.
        """

        def build(length: int) -> tuple[tors.CompiledRedactor, str]:
            redactor = tors.CompiledRedactor(
                [
                    tors.Rule.kv(
                        "creds",
                        ["a" * (length - 1) + "b"],
                        anchors=[],
                    )
                ]
            )
            return redactor, "a" * length + "=" * length

        small, small_text = build(2_000)
        large, large_text = build(4_000)
        assert small.scrub(small_text) == small_text
        assert large.scrub(large_text) == large_text

        def measure() -> tuple[float, float]:
            return min_thread_cpu_pair_ms(
                lambda: small.scrub(small_text),
                lambda: large.scrub(large_text),
            )

        def check(cpus: tuple[float, float]) -> None:
            small_ms, large_ms = cpus
            assert large_ms < 3.0 * small_ms, (
                f"2x key/delimiter windows cost {small_ms:.2f}ms -> {large_ms:.2f}ms "
                f"({large_ms / small_ms:.2f}x): every delimiter rescanned the "
                "longest-key window"
            )

        first_clean_ratio(measure, check, samples=3, label="the impossible kv suffix window")

    @pytest.mark.timing
    def test_kv_substring_matching_does_not_enumerate_nested_key_prefixes(self) -> None:
        """A `substring` kv lookup is one leftmost-longest automaton search,
        not an enumeration of every matching registered prefix. Both nested
        key sets fit the redactor's 64 KiB spec budget; the larger one makes
        an overlapping search report 61,075 matches for a single 350-byte
        token, while leftmost-longest reports only its winner."""

        def build(count: int) -> tors.CompiledRedactor:
            return tors.CompiledRedactor(
                [
                    tors.Rule.kv(
                        "creds",
                        ["a" * length for length in range(1, count + 1)],
                        key_match="substring",
                        anchors=[],
                    )
                ]
            )

        small, large = build(64), build(350)
        text = "a" * 350 + "=secret"
        expected = "a" * 350 + "=***"
        assert small.scrub(text) == expected
        assert large.scrub(text) == expected

        def calls(redactor: tors.CompiledRedactor) -> None:
            for _ in range(5):
                redactor.scrub(text)

        def measure() -> tuple[float, float]:
            return min_thread_cpu_pair_ms(lambda: calls(small), lambda: calls(large))

        def check(cpus: tuple[float, float]) -> None:
            small_ms, large_ms = cpus
            assert large_ms < 4.0 * small_ms, (
                f"64 nested keys cost {small_ms:.2f}ms and 350 cost "
                f"{large_ms:.2f}ms ({large_ms / small_ms:.2f}x): the substring "
                "lookup enumerated the matching prefixes"
            )

        first_clean_ratio(measure, check, samples=3, label="the nested kv key-count ratio")

    @pytest.mark.timing
    @pytest.mark.parametrize("key_match", ["exact", "segment"])
    def test_kv_suffix_matching_does_not_enumerate_nested_key_prefixes(
        self, key_match: str
    ) -> None:
        """A `kv` suffix lookup (`exact` or `segment`) walks a reversed prefix
        trie directly in O(K) per delimiter instead of running an overlapping
        automaton search that pays O(K^2) on nested `"a"*k` key chains. Growing
        both the nested key chain and the key run 4x (80 -> 320, well inside the
        64 KiB spec budget) stays linear (~4x, under 9x at 3x per doubling)
        while an overlapping scan quadruples per doubling (~16x)."""

        def build(count: int) -> tuple[tors.CompiledRedactor, str]:
            redactor = tors.CompiledRedactor(
                [
                    tors.Rule.kv(
                        "creds",
                        ["a" * length for length in range(1, count + 1)],
                        key_match=key_match,  # type: ignore[arg-type]
                        anchors=[],
                    )
                ]
            )
            unit = "a" * count + "=secret "
            return redactor, unit * 128

        small, small_text = build(80)
        large, large_text = build(320)
        assert small.scrub(small_text) == ("a" * 80 + "=*** ") * 128
        assert large.scrub(large_text) == ("a" * 320 + "=*** ") * 128

        _assert_linear_pair(
            lambda: small.scrub(small_text),
            lambda: large.scrub(large_text),
            factor=4,
            label=f"the nested kv {key_match} suffix chain",
        )

    @pytest.mark.timing
    def test_failed_prefix_candidate_flood_stays_linear(self) -> None:
        """A marker at every clean boundary whose tail is always empty: every
        candidate fails, none rescans the suffix. Measured 3.95 -> 8.01 ->
        15.94 -> 31.91ms at 1/2/4/8 MiB (2.03x, 1.99x, 2.00x per doubling)."""
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.prefix(
                    "airtable_like", ["pat"], min_tail=32, tail_charset="hex"
                )
            ]
        )
        _assert_linear_sweep(
            lambda size: _sized("pat.", size),
            redactor.scrub,
        )

    @pytest.mark.timing
    def test_truncated_pem_begin_flood_stays_linear(self) -> None:
        """Dense `BEGIN` markers with no `END`: the fused truncated-PEM lane
        redacts through EOF in one pass. Measured 2.24 -> 4.42 -> 9.03 ->
        18.21ms at 1/2/4/8 MiB (1.98x, 2.04x, 2.02x per doubling)."""
        redactor = tors.CompiledRedactor(
            [tors.Rule.builtin("pem", "secret:pem_key_truncated")]
        )
        _assert_linear_sweep(
            lambda size: _sized("-----BEGIN PRIVATE KEY-----\n", size),
            redactor.scrub,
        )

    @pytest.mark.timing
    def test_the_consumer_spec_over_the_log_corpus_stays_linear(self) -> None:
        """The integration shape: a staged built-in log rule, a prefix, a
        `has_digit` context, and a query `kv` over the log corpus. This is also
        the regression pin for the `non_ws_delim` run walk's per-candidate
        re-validation bug: with the old body restored this cell measures
        89.2ms -> 345.0ms at 1/2 MiB (3.87x per doubling, over the 3.0x gate);
        fixed, it measures 2.85 -> 6.14 -> 12.20 -> 26.40ms (2.15x, 1.99x,
        2.16x per doubling)."""
        unit = (
            "INFO deploy account=sk-12345678 accepted\n"
            "INFO poll health ok latency=12ms\n"
            "WARN creds ?api_key=kk1234&password=hunter2 in the query\n"
            "INFO see https://user:pass@host/var/app/file.py for the detail\n"
            "INFO auth Bearer tok1234567890abcdef accepted\n"
        )
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.builtin("userinfo", "log:uri_userinfo", stage=0),
                tors.Rule.prefix(
                    "hold_token", ["sk-", "pk-"], min_tail=7, tail_charset="token_dot"
                ),
                tors.Rule.context(
                    "bare_auth",
                    ["bearer", "basic", "token"],
                    [tors.Seg.run("non_ws_delim", min=16)],
                    sep_chars=" \t",
                    max_sep_bytes=4,
                    validator="has_digit",
                ),
                tors.Rule.kv("query_creds", ["api-key", "password"], anchors=["query"]),
            ]
        )
        _assert_linear_sweep(lambda size: _sized(unit, size), redactor.scrub)

    @pytest.mark.timing
    def test_literals_nested_matches_stay_linear(self) -> None:
        """A nested literal set (`foo`, `foo_bar`, `foo_bar_baz`, `bar_baz`)
        over a match-dense haystack exercises the bounded horizon buffer and
        longest-first per-start drain on every hit."""
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.literals(
                    "known",
                    ["foo", "foo_bar", "foo_bar_baz", "bar_baz", "baz_qux"],
                )
            ]
        )
        unit = "foo_bar_baz_qux foo_bar foo bar_baz plain-text "
        assert redactor.scrub(unit) == "*** *** *** *** plain-text "
        _assert_linear_sweep(
            lambda size: _sized(unit, size),
            redactor.scrub,
            sizes=(0.25, 0.5, 1, 2),
        )

    @pytest.mark.timing
    def test_same_stage_strict_auth_subsumption_stays_linear(self) -> None:
        """Surviving strict spans suppress companion spans in one ordered walk,
        not a strict-by-companion comparison for every repeated header."""
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.builtin("strict", "log:auth_headers_strict"),
                tors.Rule.builtin("companion", "log:auth_headers"),
            ]
        )
        unit = "Authorization: Bearer abcdef123456\n"
        small = unit * 4_000
        large = unit * 16_000
        expected_unit = "Authorization: Bearer ***\n"
        assert redactor.scrub(small) == expected_unit * 4_000
        assert redactor.scrub(large) == expected_unit * 16_000

        _assert_process_cpu_growth(
            lambda: redactor.scrub(small),
            lambda: redactor.scrub(large),
            factor=4,
            label="the same-stage strict-auth subsumption pin",
        )

    @pytest.mark.timing
    def test_log_all_preset_stays_linear(self) -> None:
        """The fused `log:all` preset runs every log lane once and k-way merges
        their start-ordered span streams before splicing."""
        redactor = tors.CompiledRedactor([tors.Rule.builtin("log", "log:all")])
        unit = (
            "INFO postgres://user:pass@db.internal:5432/app?api_key=kk1234&password=p1\n"
            "INFO Authorization: Bearer tok1234567890abcdef Cookie: sid=abc; theme=dark\n"
            "INFO Bearer status-secret https://token@host host=db password=p2\n"
            "INFO health ok latency=12ms status=200\n"
        )
        assert "***" in redactor.scrub(unit)
        _assert_linear_sweep(
            lambda size: _sized(unit, size),
            redactor.scrub,
            sizes=(0.25, 0.5, 1, 2),
        )

    @pytest.mark.timing
    def test_diverging_multistage_folded_scan_stays_linear(self) -> None:
        """Dense alternating staged credentials at N -> 2N -> 4N under the
        dropping `nfkc_renderless` fold mode: folded stage-0 oauth matches
        consume stage-1 password anchors throughout the corpus, so the
        diverged raw shadow, coalesced offset maps, and projected obligations
        run over the whole input. Linear provenance projection doubles near 2x per
        doubling; a per-obligation map rescan or rebuilding the raw buffer
        would blow through the 3.0x-per-doubling gate."""
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.builtin("oauth", "log:oauth_tokens", stage=0),
                tors.Rule.kv(
                    "password_kv",
                    ["password"],
                    anchors=("header", "conninfo"),
                    allow_spaces=True,
                    stage=1,
                ),
            ]
        )
        unit = "access_token: tok123\npassword: pwd123\n"
        counts = (1_000, 2_000, 4_000)
        texts = [unit * count for count in counts]
        for text in texts:
            out = redactor.scrub_folded(text, mode="nfkc_renderless")
            assert "tok123" not in out
            assert "pwd123" not in out
            assert "access_token: ***" in out

        def scan(text: str) -> str:
            return redactor.scrub_folded(text, mode="nfkc_renderless")

        _assert_process_cpu_growth(
            lambda: scan(texts[0]),
            lambda: scan(texts[1]),
            factor=2,
            label="the diverging multi-stage folded N to 2N pin",
        )
        _assert_process_cpu_growth(
            lambda: scan(texts[1]),
            lambda: scan(texts[2]),
            factor=2,
            label="the diverging multi-stage folded 2N to 4N pin",
        )
        _assert_linear_pair(
            lambda: scan(texts[0]),
            lambda: scan(texts[2]),
            factor=4,
            label="the diverging multi-stage folded sweep pin",
        )

    @pytest.mark.timing
    @pytest.mark.parametrize("rule_name", ["auth_headers", "auth_headers_strict"])
    def test_repeated_folded_auth_header_lines_stay_linear(self, rule_name: str) -> None:
        """Repeated `authorization: a key=b\\n` lines folded under
        `nfkc_renderless` drop their newlines and glue every header after the
        first onto the previous line's trailing word byte. Folded boundary
        restoration must reuse line-scoped tail memos across anchor probes so
        4x input stays linear (~4x) instead of rescanning to end of line on
        every header (~16x). Measured with thread CPU (`min_thread_cpu_ms`)
        through `first_clean_ratio`."""
        redactor = tors.CompiledRedactor(
            [tors.Rule.builtin(rule_name, f"log:{rule_name}")],
            max_rounds=2,
        )
        unit = "authorization: a key=b\n"
        small_text = unit * 400
        large_text = unit * 1_600

        def measure() -> tuple[float, float]:
            return (
                min_thread_cpu_ms(
                    lambda: redactor.scrub_folded(small_text, mode="nfkc_renderless")
                ),
                min_thread_cpu_ms(
                    lambda: redactor.scrub_folded(large_text, mode="nfkc_renderless")
                ),
            )

        def check(cpus: tuple[float, float]) -> None:
            _assert_linear_per_doubling(cpus[0], cpus[1], 4, LINEAR_GATE_PER_DOUBLING)

        first_clean_ratio(
            measure,
            check,
            samples=3,
            label=f"the repeated folded {rule_name} header lines pin",
        )

    @pytest.mark.timing
    @pytest.mark.parametrize("rule_name", ["auth_headers", "auth_headers_strict"])
    @pytest.mark.parametrize(
        "unit",
        ["authorization=a key=b\n", "authorization=key=b\n"],
        ids=["a-key-b", "key-b"],
    )
    def test_repeated_folded_equals_only_auth_header_lines_stay_linear(
        self, rule_name: str, unit: str
    ) -> None:
        """Repeated equals-only `authorization=...` lines folded under
        `nfkc_renderless` glue every header onto the previous line's trailing
        word byte without a colon frame. Query-boundary trimming in anchor
        evaluation must stay linear in input length instead of rescanning the
        remaining line per header."""
        redactor = tors.CompiledRedactor(
            [tors.Rule.builtin(rule_name, f"log:{rule_name}")],
            max_rounds=2,
        )
        small_text = unit * 1_000
        large_text = unit * 4_000

        def measure() -> tuple[float, float]:
            return (
                min_thread_cpu_ms(
                    lambda: redactor.scrub_folded(small_text, mode="nfkc_renderless")
                ),
                min_thread_cpu_ms(
                    lambda: redactor.scrub_folded(large_text, mode="nfkc_renderless")
                ),
            )

        def check(cpus: tuple[float, float]) -> None:
            _assert_linear_per_doubling(cpus[0], cpus[1], 4, LINEAR_GATE_PER_DOUBLING)

        first_clean_ratio(
            measure,
            check,
            samples=3,
            label=(
                f"the repeated folded equals-only {rule_name} {unit!r} header lines pin"
            ),
        )

    @pytest.mark.timing
    @pytest.mark.parametrize(
        ("shape", "rule_name"),
        [
            ("negative-prose-tail", "auth_headers_strict"),
            ("authorization-unknown-scheme", "auth_headers_strict"),
            ("api-key-afoo", "api_key_headers"),
            ("api-key-a-foo", "api_key_headers"),
            ("api-key-comma-list", "api_key_headers"),
            ("bearer-x", "auth_headers_strict"),
            ("key-eq-b", "auth_headers_strict"),
            ("mixed-delimiters", "auth_headers_strict"),
        ],
    )
    def test_repeated_folded_auth_header_sibling_shapes_stay_linear(
        self, shape: str, rule_name: str
    ) -> None:
        """Folded repeated auth headers on the certified-splice, fail-closed,
        and multi-step handoff paths must reuse line-scoped tail memos so a 4x
        input stays linear instead of rescanning the remaining line per
        header."""
        redactor = tors.CompiledRedactor(
            [tors.Rule.builtin(rule_name, f"log:{rule_name}")],
            max_rounds=2,
        )
        units = {
            "negative-prose-tail": ("authorization: a key=b\n", "Bearer secret"),
            "authorization-unknown-scheme": ("authorization: a foo\n", ""),
            "api-key-afoo": ("x-api-key: afoo\n", ""),
            "api-key-a-foo": ("x-api-key: a foo\n", ""),
            "api-key-comma-list": ("x-api-key: a, b\n", ""),
            "bearer-x": ("authorization: Bearer x\n", ""),
            "key-eq-b": ("authorization: key=b\n", ""),
            "mixed-delimiters": (
                "authorization: a key=b\nauthorization=a key=b\n",
                "",
            ),
        }
        unit, tail = units[shape]
        small_text = (unit * 400) + tail
        large_text = (unit * 1_600) + tail

        def measure() -> tuple[float, float]:
            return (
                min_thread_cpu_ms(
                    lambda: redactor.scrub_folded(small_text, mode="nfkc_renderless")
                ),
                min_thread_cpu_ms(
                    lambda: redactor.scrub_folded(large_text, mode="nfkc_renderless")
                ),
            )

        def check(cpus: tuple[float, float]) -> None:
            _assert_linear_per_doubling(cpus[0], cpus[1], 4, LINEAR_GATE_PER_DOUBLING)

        first_clean_ratio(
            measure,
            check,
            samples=3,
            label=f"the repeated folded {shape} pin",
        )


class TestCompiledRedactorUrlScaling:
    """The zero-regex URL rule over the adversarial shapes its scanner's
    linearity contract names. Each shape is a spelling a careless scanner
    rescans from every candidate; the cell measures the same equal-span growth
    ratio the other redactor sweeps use. A 1 -> 2 MiB pair is enough because a
    per-candidate rescan is quadratic: it grows about four times per doubling
    where a linear path grows about two."""

    @pytest.mark.timing
    def test_malformed_nested_authority_flood_stays_linear(self) -> None:
        """A URL candidate whose authority ends at prose punctuation, repeated
        across the text. Every rejected authority interval must stay disjoint
        from the next candidate's."""
        redactor = tors.CompiledRedactor([tors.Rule.url("link")])
        assert redactor.scrub("http://a,") == "***,"
        _assert_linear_sweep(
            lambda size: _sized("http://a,", size),
            redactor.scrub,
            sizes=(1, 2),
        )

    @pytest.mark.timing
    def test_nested_anchor_flood_stays_linear(self) -> None:
        """`a://` repeated: each anchor's scheme is unconfigured, so the walk
        advances one byte past it and can never rescan the run."""
        redactor = tors.CompiledRedactor([tors.Rule.url("link")])
        assert redactor.scrub("a://") == "a://"
        _assert_linear_sweep(
            lambda size: _sized("a://", size),
            redactor.scrub,
            sizes=(1, 2),
        )

    @pytest.mark.timing
    def test_percent_flood_in_one_url_stays_linear(self) -> None:
        """A single URL whose path is a percent flood: the component scan reads
        each byte once and the stray `%` keeps the whole token fail-closed."""
        redactor = tors.CompiledRedactor([tors.Rule.url("link")])

        def text(size: int) -> str:
            return "https://a.test/" + "%" * max(1, size)

        assert redactor.scrub(text(8)) == "***"
        _assert_linear_sweep(text, redactor.scrub, sizes=(1, 2))

    @pytest.mark.timing
    def test_unclosed_ipv6_literal_stays_linear(self) -> None:
        """An unclosed `[` stops at the first byte an IPv6 spelling cannot
        hold, so each rejected literal walks only its own bytes rather than the
        rest of the text."""
        redactor = tors.CompiledRedactor([tors.Rule.url("link")])
        assert redactor.scrub("https://[a: ") == "https://[a: "
        _assert_linear_sweep(
            lambda size: _sized("https://[a: ", size),
            redactor.scrub,
            sizes=(1, 2),
        )

    @pytest.mark.timing
    def test_near_miss_scheme_flood_stays_linear(self) -> None:
        """Scheme runs at the scanner's 64-byte bound that name nothing: each
        backward walk is bounded, and an unconfigured run consumes no later
        anchor."""
        redactor = tors.CompiledRedactor([tors.Rule.url("link")])
        unit = "a" * 64 + "://x "
        assert redactor.scrub(unit) == unit
        _assert_linear_sweep(
            lambda size: _sized(unit, size),
            redactor.scrub,
            sizes=(1, 2),
        )


class TestFoldScaling:
    @pytest.mark.timing
    def test_nfkc_fold_with_offsets_stays_linear(self) -> None:
        """`fold_with_offsets(mode="nfkc_invisible")` over prose with a
        zero-width space and a soft hyphen spliced in every few words: the
        non-identity lane (a fresh string plus the per-character offset
        vector). Sweeps 0.25/0.5/1/2 MiB (3 doublings, 8x span): each input's
        `origins: Vec<usize>` capacity (2/4/8/16 MiB) stays strictly below
        64-bit Linux glibc's 32 MiB `DEFAULT_MMAP_THRESHOLD_MAX` (at 4 MiB,
        `3,615,750` kept chars double `Vec<usize>` to `32 MiB`, which with
        glibc's 16-byte chunk header hits `>= 32 MiB` and triggers a `brk`-to-
        `mmap` zero-page-fault cliff on every call) so the sweep measures the
        fold's scaling rather than the allocator boundary."""
        words = "the quarterly sample interval changed after the bushing torque spec moved "

        def build(size_bytes: int) -> str:
            unit = "".join(
                f"{word}{chr(0x200B) if index % 2 else chr(0x00AD)} "
                for index, word in enumerate(words.split(" "))
            )
            return _sized(unit, size_bytes)

        _assert_linear_sweep(
            build,
            lambda text: tors.fold_with_offsets(text),
            sizes=(0.25, 0.5, 1, 2),
        )

    @pytest.mark.timing
    def test_the_nfkc_expansion_bomb_aborts_immediately_at_max_chars(self) -> None:
        """An 18x `U+FDFA` bomb must abort at `max_chars` instead of
        materializing: the cap is checked inside the expansion loop, so the
        work is constant in the input size. Asserted by both outcomes -- every
        size raises `ValueError`, and the 8 MiB bomb completes inside a 100ms
        budget (a materializing fold of 8 MiB/3 bytes x 18 is hundreds of MiB
        of output, orders of magnitude past that)."""
        for mib in (1, 2, 4, 8):
            text = "\ufdfa" * (mib * _MIB // 3)

            def fire(text: str = text) -> None:
                with pytest.raises(ValueError, match="max_chars"):
                    tors.fold_with_offsets(text, max_chars=1024)

            assert_bounded(fire, 0.1, samples=3, label=f"the {mib} MiB NFKC bomb")


class TestTruncatePrefixScaling:
    @pytest.mark.timing
    def test_non_ascii_word_tail_stays_outside_a_small_prefix_budget(self) -> None:
        """A long non-ASCII word must not make word segmentation scan the tail."""
        small_text = "é" * 4096
        large_text = "é" * (4 * _MIB)

        for text in (small_text, large_text):
            assert tors.truncate_to_bounds(text, 64, "word") == "é" * 64
            assert tors.truncate_to_bytes(text, 128, "word") == "é" * 64

        def measure() -> tuple[float, float]:
            return min_thread_cpu_pair_ms(
                lambda: tors.truncate_to_bounds(small_text, 64, "word"),
                lambda: tors.truncate_to_bounds(large_text, 64, "word"),
            )

        def check(cpus: tuple[float, float]) -> None:
            small, large = cpus
            assert large < 8 * small, (
                f"small-budget word truncation scanned the non-ASCII tail: "
                f"{small:.3f}ms -> {large:.3f}ms CPU"
            )

        first_clean_ratio(measure, check, samples=3, label="the non-ASCII word prefix bound")

    @pytest.mark.timing
    def test_non_aterm_sentence_break_does_not_trigger_sb8_tail_lookahead(self) -> None:
        """An STerm break is final without SB8 right-context resolution,
        even when an unterminated neutral tail extends beyond the budget."""
        small_text = "a!" + "#" * 4094
        large_text = "a!" + "#" * (4 * _MIB - 2)

        for text in (small_text, large_text):
            assert tors.truncate_to_bounds(text, 64, "sentence") == "a!"
            assert tors.truncate_to_bytes(text, 64, "sentence") == "a!"

        def measure() -> tuple[float, float]:
            return min_thread_cpu_pair_ms(
                lambda: tors.truncate_to_bounds(small_text, 64, "sentence"),
                lambda: tors.truncate_to_bounds(large_text, 64, "sentence"),
            )

        def check(cpus: tuple[float, float]) -> None:
            small, large = cpus
            assert large < 8 * small, (
                f"STerm truncation scanned SB8-neutral tail: {small:.3f}ms -> {large:.3f}ms CPU"
            )

        first_clean_ratio(measure, check, samples=3, label="the STerm prefix bound")

    @pytest.mark.timing
    def test_unterminated_sentence_tail_stays_outside_a_small_prefix_budget(self) -> None:
        """A terminator inside a tiny budget must not make sentence segmentation
        scan an unterminated multi-megabyte tail before reporting the first segment."""
        small_text = "a." + "b" * 4094
        large_text = "a." + "b" * (4 * _MIB - 2)

        for text in (small_text, large_text):
            assert tors.truncate_to_bounds(text, 2, "sentence") == "a."
            assert tors.truncate_to_bytes(text, 2, "sentence") == "a."

        def measure() -> tuple[float, float]:
            return min_thread_cpu_pair_ms(
                lambda: tors.truncate_to_bounds(small_text, 2, "sentence"),
                lambda: tors.truncate_to_bounds(large_text, 2, "sentence"),
            )

        def check(cpus: tuple[float, float]) -> None:
            small, large = cpus
            assert large < 8 * small, (
                f"small-budget sentence truncation scanned the tail: "
                f"{small:.3f}ms -> {large:.3f}ms CPU"
            )

        first_clean_ratio(measure, check, samples=3, label="the sentence prefix bound")

    @pytest.mark.timing
    def test_zero_prefix_budget_avoids_proportional_word_segmentation(self) -> None:
        """A zero total budget and an exact-fit marker both leave no prefix
        bytes, so they must return in O(1) without scanning the input."""
        text = "é" * (4 * _MIB)
        cases = ((0, 1, "", ""), (3, 4, "...", "..."))

        def truncate(max_bytes: int, ellipsis: str) -> str:
            return tors.truncate_to_bytes(text, max_bytes, "word", ellipsis)

        for zero_max, scanned_max, ellipsis, expected in cases:
            assert truncate(zero_max, ellipsis) == expected
            assert truncate(scanned_max, ellipsis) == expected

        for zero_max, _scanned_max, ellipsis, _expected in cases:
            cpu_ms = min_thread_cpu_ms(truncate, zero_max, ellipsis, samples=5)
            assert cpu_ms < 5.0, (
                f"zero-prefix call ({zero_max=}, {ellipsis=!r}) cost "
                f"{cpu_ms:.2f}ms CPU, exceeding the 5.0ms O(1) ceiling"
            )


# --- truncate_suffix_to_bounds: Regional Indicator linear scaling pin --------------
#
# `unicode-segmentation`'s `UWordBounds::next_back()` re-scans Regional
# Indicator runs back to byte 0 on every pair (Theta(N^2) on `"🇺" * N`).
# Forward-only segmentation stays strictly O(N); this pin guards against any
# regression to `.split_word_bounds().rev()`.


class TestTruncateSuffixScaling:
    @pytest.mark.timing
    def test_truncate_suffix_regional_indicator_run_stays_linear(self) -> None:
        """10k -> 40k Regional Indicator codepoints (4x) at max_chars = N // 2,
        boundary="word": forward-only segmentation stays O(N) (< 3.0x per
        doubling), whereas `split_word_bounds().rev()` is quadratic (~4x per
        doubling, ~16x at 4x)."""
        small_text = "\U0001f1fa" * 10_000
        large_text = "\U0001f1fa" * 40_000

        def measure() -> tuple[float, float]:
            return min_thread_cpu_pair_ms(
                lambda: tors.truncate_suffix_to_bounds(small_text, 5_000, "word"),
                lambda: tors.truncate_suffix_to_bounds(large_text, 20_000, "word"),
            )

        def check(cpus: tuple[float, float]) -> None:
            small, large = cpus
            _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)

        first_clean_ratio(
            measure, check, samples=3, label="the truncate_suffix_to_bounds RI scaling pin"
        )


# --- grapheme_bounds: linear segmentation over adversarial cluster shapes ----------
#
# `unicode-segmentation`'s forward grapheme iterator is linear, but the UAX #29
# lookback classes are where a per-position boundary test (a
# `GraphemeCursor::is_boundary` call at every offset, which re-reads the
# preceding context) or a codepoint offset conversion that re-counts from byte
# 0 would turn quadratic. Each shape below is one long run of a single
# lookback class, so that class's scan is the whole cost: GB12/GB13 Regional
# Indicator pairing, the GB9 Extend chain after one base, and the GB9c Indic
# conjunct (Consonant Linker Consonant).


def _assert_grapheme_bounds_pair(small_text: str, large_text: str, label: str) -> None:
    """The four-times growth pin over a `grapheme_bounds` corpus pair, in the
    file's shared equal-span/retry discipline."""
    _assert_linear_pair(
        lambda: tors.grapheme_bounds(small_text),
        lambda: tors.grapheme_bounds(large_text),
        factor=4,
        label=label,
    )


class TestGraphemeBoundsScaling:
    @pytest.mark.timing
    def test_grapheme_bounds_regional_indicator_run_stays_linear(self) -> None:
        """40k -> 160k Regional Indicators (4x; 20k -> 80k flag-pair clusters):
        measured 1.3-1.4ms -> 5.7-6.2ms, ratio 4.2-4.6 against the 9.0x
        allowance (3.0x per doubling). GB12/GB13 pair counting re-reading the
        run at each boundary measures ~4x per doubling here."""
        _assert_grapheme_bounds_pair(
            "\U0001f1fa" * 40_000,
            "\U0001f1fa" * 160_000,
            "the grapheme_bounds Regional Indicator run pin",
        )

    @pytest.mark.timing
    def test_grapheme_bounds_combining_mark_flood_stays_linear(self) -> None:
        """One base plus 200k -> 800k combining acutes (4x in the codepoint
        length of the single GB9 Extend chain): measured 1.0-1.1ms ->
        4.2-4.3ms, ratio 3.98-4.01 against the 9.0x allowance. A boundary test
        that walks back through the Extend chain at every offset is quadratic
        on this shape."""
        _assert_grapheme_bounds_pair(
            "e" + "\u0301" * 200_000,
            "e" + "\u0301" * 800_000,
            "the grapheme_bounds combining-mark flood pin",
        )

    @pytest.mark.timing
    def test_grapheme_bounds_indic_conjunct_flood_stays_linear(self) -> None:
        """40k -> 160k GB9c conjuncts (KA VIRAMA SSA, 120k -> 480k
        codepoints and 40k -> 160k clusters): measured 3.9ms -> 15.9-16.2ms,
        ratio 4.05-4.20 against the 9.0x allowance. GB9c's linker lookback
        re-scanned per boundary is the quadratic class here."""
        _assert_grapheme_bounds_pair(
            "\u0915\u094d\u0937" * 40_000,
            "\u0915\u094d\u0937" * 160_000,
            "the grapheme_bounds Indic conjunct flood pin",
        )


class TestKeyMatcherScaling:
    @pytest.mark.timing
    def test_key_matcher_camel_and_separator_matching_stays_linear_in_the_key_length(self) -> None:
        """`CompiledKeyMatcher.matching_key` with `split_camel_case=True` and
        `separator_equivalence=True` over a large registration set (1,024 keys)
        and a match-dense haystack: every
        `xApiKey.api-key.` unit hits in both the raw and the camel-canonicalized
        pass, so a per-candidate rescan, a re-canonicalization per match, or an
        insertion map scanned per match would all grow superlinearly here.

        Sweeps 64 KiB/128 KiB/256 KiB/512 KiB (3 doublings): measured 1.10 ->
        2.25 -> 4.71 -> 10.23ms (2.04x, 2.10x, 2.17x per doubling). The sweep
        stops at 512 KiB to keep this adversarial, allocation-heavy shape
        quick: the camel pass allocates a `usize` per camelCase boundary in
        addition to the canonicalized input bytes.

        The key length here is the adversarial shape, not a realistic metadata
        key: real keys are short (see the key-count cell below, which measures
        the per-call path at that size)."""
        keys = ["api_key", *[f"filler{index}_value" for index in range(1023)]]
        matcher = tors.CompiledKeyMatcher(
            keys, split_camel_case=True, separator_equivalence=True
        )
        unit = "xApiKey.api-key."
        assert matcher.matching_key(unit) == "api_key"

        _assert_linear_sweep(
            lambda size: _sized(unit, size),
            matcher.matching_key,
            sizes=(0.0625, 0.125, 0.25, 0.5),
        )

    @pytest.mark.timing
    @pytest.mark.parametrize("axis", ["keys", "exact_keys"])
    def test_key_matcher_matching_does_not_scale_with_the_registered_key_count(
        self, axis: str
    ) -> None:
        """One compiled automaton plus a sorted exact-key index, so a call
        walks the key it is given and never linearly scans either registration
        list: 64x more registered entries in `keys` or `exact_keys` must not
        cost linearly more per call.

        The gate is 2.0x, well below the linear-rescan class it must fail on.
        Each draw is per 50,000-call batch so the Python call overhead is the
        same on both sides and the ratio measures the per-call path, not the
        loop."""

        def build(count: int) -> tors.CompiledKeyMatcher:
            if axis == "keys":
                keys = ["api_key", *[f"filler{index}_value" for index in range(count - 1)]]
                exact_keys: list[str] = []
            else:
                keys = ["api_key"]
                exact_keys = [f"exact{index}_value" for index in range(count - 1)]
            return tors.CompiledKeyMatcher(
                keys,
                exact_keys=exact_keys,
                split_camel_case=True,
                separator_equivalence=True,
            )

        text = "http.request.headers.xApiKey"
        small, large = build(64), build(4096)
        assert small.matching_key(text) == "api_key"
        assert large.matching_key(text) == "api_key"

        def calls(matcher: tors.CompiledKeyMatcher) -> None:
            for _ in range(50_000):
                matcher.matching_key(text)

        def measure() -> tuple[float, float]:
            return min_thread_cpu_pair_ms(lambda: calls(small), lambda: calls(large))

        def check(cpus: tuple[float, float]) -> None:
            small_ms, large_ms = cpus
            assert large_ms < 2.0 * small_ms, (
                f"64 registered {axis} cost {small_ms:.2f}ms per 50,000 calls and "
                f"4,096 cost {large_ms:.2f}ms ({large_ms / small_ms:.2f}x): the "
                "per-call path grew with the key count"
            )

        first_clean_ratio(measure, check, samples=3, label=f"the {axis}-count ratio")

    @pytest.mark.timing
    def test_key_matcher_canonical_duplicates_do_not_restore_per_key_rescan(self) -> None:
        """Equivalent registrations share one automaton pattern, but resolving
        a non-literal spelling must not walk the whole duplicate group."""

        def build(count: int) -> tors.CompiledKeyMatcher:
            return tors.CompiledKeyMatcher(
                ["api_key"] * count,
                split_camel_case=True,
                separator_equivalence=True,
            )

        text = "http.request.headers.x-api-key"
        small, large = build(64), build(4096)
        assert small.matching_key(text) == "api_key"
        assert large.matching_key(text) == "api_key"

        def calls(matcher: tors.CompiledKeyMatcher) -> None:
            for _ in range(10_000):
                matcher.matching_key(text)

        def measure() -> tuple[float, float]:
            return min_thread_cpu_pair_ms(lambda: calls(small), lambda: calls(large))

        def check(cpus: tuple[float, float]) -> None:
            small_ms, large_ms = cpus
            assert large_ms < 2.0 * small_ms, (
                f"64 equivalent registrations cost {small_ms:.2f}ms and 4,096 cost "
                f"{large_ms:.2f}ms ({large_ms / small_ms:.2f}x): resolving one "
                "canonical hit is walking the registration group"
            )

        first_clean_ratio(measure, check, samples=3, label="the canonical-group ratio")


class TestStripHtmlTagsScaling:
    """The single-pass tag scanner's complexity pins: each adversarial
    shape repeats one scanner trap 20,000 and 40,000 times, with fast
    memchr-dominated cells repeated per timed call so both small and large
    CPU draws sit in the ~0.5-4ms band (free of microsecond timer jitter while
    keeping both sizes cache-resident). A correct pass is strictly monotonic
    (one hop per byte, at most one unterminated-tag EOF break), so the
    doubling stays near 2x; a rescan per `<` (the quadratic trap) blows
    through the 3.0x gate."""

    @pytest.mark.timing
    @pytest.mark.parametrize(
        ("unit", "expected", "repeats"),
        [
            # An unterminated ordinary tag at EOF: the whole input is literal
            # and returned borrowed, in one pass.
            ("<tag", None, 16),
            # The same EOF policy behind a quoted attribute value.
            ('<a title="', None, 8),
            # A drop scanner that never finds its end consumes to EOF once.
            ("<script>", "", 20),
            # A comment with no terminator.
            ("<!--", "", 4),
            # A nestable container whose depth never returns to zero.
            ("<template>", "", 4),
            # The foreign CDATA path's container.
            ("<svg>", "", 6),
            # Terminated drop-scanner shapes exercising repeated entry/exit
            # across script double-escaped states, raw-text, and foreign CDATA.
            ("<script><!--<script></script>--></script>", "", 1),
            ("<style>a<b</style>", "", 1),
            ("<svg><![CDATA[</svg>]]></svg>", "", 1),
        ],
        ids=[
            "unterminated-tag",
            "quoted-value",
            "script",
            "comment",
            "template",
            "svg",
            "script-terminated",
            "raw-text-terminated",
            "cdata-terminated",
        ],
    )
    def test_adversarial_inputs_stay_linear(
        self, unit: str, expected: str | None, repeats: int
    ) -> None:
        small = unit * 20_000
        large = unit * 40_000
        if expected is None:
            assert tors.strip_html_tags(large) is large
        else:
            assert tors.strip_html_tags(large) == expected

        def run(text: str) -> None:
            for _ in range(repeats):
                tors.strip_html_tags(text)

        _assert_linear_pair(
            lambda: run(small),
            lambda: run(large),
            factor=2,
            label=f"strip_html_tags {unit!r} scaling",
        )

    @pytest.mark.timing
    def test_separator_insertion_stays_linear(self) -> None:
        """Interleaved text and tags make every deletion a separator boundary:
        20,000 -> 40,000 boundaries must still double, so inserting a separator
        costs O(1) per boundary instead of rescanning or rebuilding the
        output."""
        small = "x<p>" * 20_000
        large = "x<p>" * 40_000
        separated = tors.strip_html_tags(large, tag_separator=" ", unescape=False)
        assert separated == " ".join(["x"] * 40_000)

        def run(text: str) -> None:
            for _ in range(6):
                tors.strip_html_tags(text, tag_separator=" ", unescape=False)

        _assert_linear_pair(
            lambda: run(small),
            lambda: run(large),
            factor=2,
            label="strip_html_tags separator scaling",
        )


class TestDocumentsPdfAnalysisScaling:
    @pytest.mark.timing
    def test_dense_two_column_page_layout_stays_near_linear(self) -> None:
        """250 -> 1,000 two-column rows (500 -> 2,000 spans, 4x) on one tall
        page through `page_layout`: the column detector and reading-order pass
        are O(S log S) (sorting + binary searches), so a 4x span increase stays
        well under 3.0x per doubling while any quadratic scan (~16x) fails."""
        import tors.documents as documents
        from documents import generate_pdf_layout

        def build(rows: int) -> bytes:
            height = rows * 12 + 40
            ops = []
            for row in range(rows):
                y = height - 20 - 12 * row
                ops.append(f"BT /F1 10 Tf 50 {y} Td (left column body line number one) Tj ET")
                ops.append(f"BT /F1 10 Tf 320 {y} Td (right column text line number one) Tj ET")
            return generate_pdf_layout(
                "\n".join(ops).encode("ascii"),
                mediabox=f"[0 0 612 {height}]",
            )

        small_pdf = build(250)
        large_pdf = build(1_000)
        (sample,) = documents.page_layout(data=small_pdf)
        assert sample.columns is not None and sample.columns.column_count == 2
        (large_sample,) = documents.page_layout(data=large_pdf)
        assert large_sample.columns is not None and large_sample.columns.column_count == 2
        assert large_sample.visual_order is not None
        assert len(large_sample.visual_order) == len(large_sample.spans)

        _assert_process_cpu_growth(
            lambda: documents.page_layout(data=small_pdf),
            lambda: documents.page_layout(data=large_pdf),
            factor=4,
            label="the PDF column-analysis scaling pin",
        )

    @pytest.mark.timing
    def test_alternating_wrapped_tables_stay_near_linear(self) -> None:
        """End-to-end `page_layout` scaling smoke pin over 40 -> 160 table bands
        (960 -> 3,840 spans, 4x) alternating between a three-column wrapped
        description table and a four-column table. The timing covers PDF open,
        span extraction, and page analysis together rather than isolating the
        detector alone, and is sized to fit the fixed page it draws on."""
        import tors.documents as documents

        small_pdf = _alternating_wrapped_table_bands(40)
        large_pdf = _alternating_wrapped_table_bands(160)
        (sample,) = documents.page_layout(data=small_pdf)
        assert sample.columns is not None
        assert (
            sample.columns.column_count,
            sample.columns.gutter,
            sample.columns.left_line_count,
        ) == (1, None, 40 * 8)
        visual_text = documents.pdf_page_text(data=small_pdf, layout="visual")[0]
        assert visual_text.startswith(
            "HVAC rooftop unit replacement works phase 0\n"
            "Controls upgrade package 0 1200,000 $1000,000\n\n"
        )
        assert (
            "Window resealing and glazing works 1 3200 $180,000 March\n\n"
            "Window resealing and glazing works 1 3201 $181,000 March"
        ) in visual_text
        (large_sample,) = documents.page_layout(data=large_pdf)
        assert large_sample.columns is not None
        assert (
            large_sample.columns.column_count,
            large_sample.columns.gutter,
            large_sample.columns.left_line_count,
        ) == (1, None, 160 * 8)
        assert large_sample.visual_order is not None
        assert sorted(large_sample.visual_order) == list(range(len(large_sample.spans)))
        assert len(large_sample.spans) == 4 * len(sample.spans)

        _assert_process_cpu_growth(
            lambda: documents.page_layout(data=small_pdf),
            lambda: documents.page_layout(data=large_pdf),
            factor=4,
            label="the wrapped-table band scaling pin",
        )

    @pytest.mark.timing
    def test_a_wide_schedule_stays_near_linear(self) -> None:
        """End-to-end `page_layout` scaling smoke pin over 150 -> 600 rows of a
        twelve-column schedule (1,800 -> 7,200 spans, 4x). The timing includes
        PDF open and span extraction alongside table analysis, not a
        detector-isolated complexity proof, and stays at or below 7,200 spans
        where upstream raw `pdf_oxide` extraction remains linear."""
        import tors.documents as documents

        small_pdf = _wide_schedule(150)
        large_pdf = _wide_schedule(600)
        (sample,) = documents.page_layout(data=small_pdf)
        assert sample.columns is not None
        assert (
            sample.columns.column_count,
            sample.columns.gutter,
            sample.columns.left_line_count,
        ) == (1, None, 150)
        visual_blocks = documents.pdf_page_text(data=small_pdf, layout="visual")[0].split("\n\n")
        assert len(visual_blocks) == 150
        assert visual_blocks[0] == "area " + " ".join(["1"] * 11)
        (large_sample,) = documents.page_layout(data=large_pdf)
        assert large_sample.columns is not None
        assert (
            large_sample.columns.column_count,
            large_sample.columns.gutter,
            large_sample.columns.left_line_count,
        ) == (1, None, 600)
        assert len(large_sample.spans) == 4 * len(sample.spans)

        _assert_process_cpu_growth(
            lambda: documents.page_layout(data=small_pdf),
            lambda: documents.page_layout(data=large_pdf),
            factor=4,
            label="the wide-schedule scanning pin",
        )

    @pytest.mark.timing
    def test_a_quarter_turned_two_column_page_stays_near_linear(self) -> None:
        """End-to-end `page_layout` scaling smoke pin over 150 -> 600 rows of
        two-column prose drawn sideways on a `/Rotate 90` page (300 -> 1,200
        spans, 4x). The timing includes PDF open, span extraction, frame
        projection, and column analysis together, not a detector-isolated
        complexity proof."""
        import tors.documents as documents

        small_pdf = _rotated_two_column_page(150)
        large_pdf = _rotated_two_column_page(600)
        (sample,) = documents.page_layout(data=small_pdf)
        assert sample.columns is not None and sample.columns.column_count == 2
        (large_sample,) = documents.page_layout(data=large_pdf)
        assert large_sample.columns is not None and large_sample.columns.column_count == 2
        assert len(large_sample.spans) == 4 * len(sample.spans)

        _assert_process_cpu_growth(
            lambda: documents.page_layout(data=small_pdf),
            lambda: documents.page_layout(data=large_pdf),
            factor=4,
            label="the rotated two-column scaling pin",
        )

    @pytest.mark.timing
    def test_many_stacked_bands_stay_near_linear(self) -> None:
        """End-to-end `page_layout` scaling smoke pin over 120 -> 480 stacked
        bands alternating between four columns and two (1,440 -> 5,760 spans,
        4x). The timing covers PDF open, span extraction, band decomposition,
        and verification together rather than isolating the detector alone."""
        import tors.documents as documents

        small_pdf = _stacked_table_bands(120)
        large_pdf = _stacked_table_bands(480)
        (sample,) = documents.page_layout(data=small_pdf)
        assert sample.columns is not None
        assert (
            sample.columns.column_count,
            sample.columns.gutter,
            sample.columns.left_line_count,
        ) == (1, None, 120 * 4)
        visual_blocks = documents.pdf_page_text(data=small_pdf, layout="visual")[0].split("\n\n")
        assert visual_blocks[0] == "Area name 0 12,500 $450,000 March"
        assert visual_blocks[1] == "Area name 0 12,500 $450,000 March"
        assert visual_blocks[4] == "\n".join(["Area name 1 12"] * 4)
        assert len(visual_blocks) == 60 * 4 + 60
        (large_sample,) = documents.page_layout(data=large_pdf)
        assert large_sample.columns is not None
        assert (
            large_sample.columns.column_count,
            large_sample.columns.gutter,
            large_sample.columns.left_line_count,
        ) == (1, None, 480 * 4)
        assert len(large_sample.spans) == 4 * len(sample.spans)

        _assert_process_cpu_growth(
            lambda: documents.page_layout(data=small_pdf),
            lambda: documents.page_layout(data=large_pdf),
            factor=4,
            label="the stacked-band scaling pin",
        )

    @pytest.mark.timing
    def test_an_over_wide_grid_declines_without_superlinear_work(self) -> None:
        """End-to-end `page_layout` scaling smoke pin over 100 -> 400 rows of an
        eighteen-column grid (1,800 -> 7,200 spans, 4x) that declines past the
        sixteen-column table cap. The timing includes PDF open and span
        extraction alongside the early decline, not a detector-isolated
        complexity proof, and stays at or below 7,200 spans where upstream raw
        `pdf_oxide` extraction remains linear."""
        import tors.documents as documents

        small_pdf = _over_cap_grid(100)
        large_pdf = _over_cap_grid(400)
        (sample,) = documents.page_layout(data=small_pdf)
        assert sample.columns is None and sample.visual_order is None
        (large_sample,) = documents.page_layout(data=large_pdf)
        assert large_sample.columns is None and large_sample.visual_order is None
        assert len(large_sample.spans) == 4 * len(sample.spans)

        _assert_process_cpu_growth(
            lambda: documents.page_layout(data=small_pdf),
            lambda: documents.page_layout(data=large_pdf),
            factor=4,
            label="the over-cap grid decline pin",
        )

    @pytest.mark.timing
    def test_multi_band_banner_and_prose_page_layout_stays_near_linear(self) -> None:
        """End-to-end `page_layout` scaling smoke pin over 30 -> 120 repeating
        banner-plus-prose blocks on one fixed-height page (180 -> 720 spans,
        4x). The multi-band prose shortcut must keep band handling linear while
        preserving the single-column verdict, full visual order, and exact
        span order."""
        import tors.documents as documents

        small_pdf = _banner_and_prose_page(30)
        large_pdf = _banner_and_prose_page(120)
        (sample,) = documents.page_layout(data=small_pdf)
        assert sample.columns is not None
        assert (
            sample.columns.column_count,
            sample.columns.gutter,
            sample.columns.left_line_count,
        ) == (1, None, 30 * 6)
        small_lines = _banner_and_prose_lines(30)
        assert [span.text for span in sample.spans] == small_lines
        assert sample.visual_order == list(range(30 * 6))

        (large_sample,) = documents.page_layout(data=large_pdf)
        assert large_sample.columns is not None
        assert (
            large_sample.columns.column_count,
            large_sample.columns.gutter,
            large_sample.columns.left_line_count,
        ) == (1, None, 120 * 6)
        assert [span.text for span in large_sample.spans] == _banner_and_prose_lines(120)
        assert large_sample.visual_order == list(range(120 * 6))

        _assert_process_cpu_growth(
            lambda: documents.page_layout(data=small_pdf),
            lambda: documents.page_layout(data=large_pdf),
            factor=4,
            label="the multi-band banner and prose layout scaling pin",
        )

    @pytest.mark.timing
    def test_multi_band_banner_and_prose_pdf_page_text_stays_near_linear(self) -> None:
        """End-to-end `pdf_page_text` scaling smoke pin over the same 30 -> 120
        banner-plus-prose blocks (180 -> 720 lines, 4x), with the exact visual
        text pinned before timing so the shortcut cannot drop or reorder a
        banner or prose row."""
        import tors.documents as documents

        small_pdf = _banner_and_prose_page(30)
        large_pdf = _banner_and_prose_page(120)
        assert documents.pdf_page_text(data=small_pdf, layout="visual") == [
            "\n".join(_banner_and_prose_lines(30))
        ]
        assert documents.pdf_page_text(data=large_pdf, layout="visual") == [
            "\n".join(_banner_and_prose_lines(120))
        ]

        _assert_process_cpu_growth(
            lambda: documents.pdf_page_text(data=small_pdf, layout="visual"),
            lambda: documents.pdf_page_text(data=large_pdf, layout="visual"),
            factor=4,
            label="the multi-band banner and prose text scaling pin",
        )


class TestDocumentsPdfInspectionScaling:
    @pytest.mark.timing
    def test_pdf_outlines_and_pages_stay_near_linear(self) -> None:
        """Bookmarks and pages both grow 4x (400 pages / 1,600 bookmarks
        -> 1,600 pages / 6,400 bookmarks) through `pdf_outlines`. The explicit
        destinations resolve through one page index rather than a per-bookmark
        page scan, so the growth stays near 4x while any O(B x P) regression
        reads ~16x against the 3.0x-per-doubling gate."""
        import tors.documents as documents
        from documents import generate_pdf_bookmarks

        small_pdf = generate_pdf_bookmarks(400, 1_600)
        large_pdf = generate_pdf_bookmarks(1_600, 6_400)
        small_items = documents.pdf_outlines(data=small_pdf)
        large_items = documents.pdf_outlines(data=large_pdf)
        assert len(small_items) == 1_600
        assert len(large_items) == 6_400
        assert all(item.page_index is not None for item in small_items)
        assert all(item.page_index is not None for item in large_items)

        _assert_process_cpu_growth(
            lambda: documents.pdf_outlines(data=small_pdf),
            lambda: documents.pdf_outlines(data=large_pdf),
            factor=4,
            label="the bookmark and page scaling pin",
        )

    @pytest.mark.timing
    def test_pdf_outline_named_destinations_stay_near_linear(self) -> None:
        """Named destinations and the bookmarks that resolve them both grow
        4x (3,000 destinations / 1,200 bookmarks -> 12,000 / 4,800) through
        `pdf_outlines`. The name tree is indexed once per call, so the work is
        O(P + B + N); rebuilding or scanning the tree per bookmark would read
        ~16x against the 3.0x-per-doubling gate."""
        import tors.documents as documents
        from documents import generate_pdf_named_destinations

        small_pdf = generate_pdf_named_destinations(10, 3_000, 1_200)
        large_pdf = generate_pdf_named_destinations(10, 12_000, 4_800)
        small_items = documents.pdf_outlines(data=small_pdf)
        large_items = documents.pdf_outlines(data=large_pdf)
        assert len(small_items) == 1_200
        assert len(large_items) == 4_800
        assert [item.page_index for item in small_items[:11]] == list(range(10)) + [0]
        assert all(item.page_index is not None for item in large_items)

        _assert_process_cpu_growth(
            lambda: documents.pdf_outlines(data=small_pdf),
            lambda: documents.pdf_outlines(data=large_pdf),
            factor=4,
            label="the named-destination index scaling pin",
        )

    @pytest.mark.timing
    def test_pdf_form_widget_alias_resolution_stays_near_linear(self) -> None:
        """Repeated aliases must not deep-clone their large terminal objects.

        Both the alias count and the terminal dictionary size grow 4x. Resolving
        each alias independently would clone O(A x N) objects, while a
        request-scoped resolution cache stays O(A + N).
        """
        import tors.documents as documents
        from documents import pdf_from_objects

        def build(alias_count: int, dictionary_entries: int) -> bytes:
            first_widget_id = 6
            page_alias_id = first_widget_id + alias_count + 1
            annotation_alias_id = page_alias_id + 1
            annotation_target_id = annotation_alias_id + 1
            widget_ids = list(range(first_widget_id, page_alias_id))
            annotations = " ".join(f"{annotation_alias_id} 0 R" for _ in range(alias_count))
            fields = " ".join(f"{widget_id} 0 R" for widget_id in widget_ids)
            objects = [
                b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                (
                    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                    f"/Annots [{annotations}] >>"
                ).encode("ascii"),
                "<< /Fields [5 0 R] >>".encode("ascii"),
                f"<< /T (f) /FT /Tx /Kids [{fields}] >>".encode("ascii"),
            ]
            objects.extend(
                f"<< /Rect [0 0 10 10] /P {page_alias_id} 0 R >>".encode("ascii")
                for _ in range(alias_count)
            )
            objects.append(b"<< /Rect [0 0 10 10] >>")
            objects.append(b"3 0 R")
            objects.append(f"{annotation_target_id} 0 R".encode("ascii"))
            objects.append(
                (
                    "<< /Subtype /Stamp "
                    + " ".join(
                        f"/K{index} ({'x' * 32})" for index in range(dictionary_entries)
                    )
                    + " >>"
                ).encode("ascii")
            )
            return pdf_from_objects(objects)

        small_pdf = build(2_000, 500)
        large_pdf = build(8_000, 2_000)
        for raw, expected_widgets in ((small_pdf, 2_001), (large_pdf, 8_001)):
            (field,) = documents.pdf_form_fields(data=raw)
            assert len(field.widgets) == expected_widgets
            assert all(widget.page_index == 0 for widget in field.widgets[:-1])
            assert field.widgets[-1].page_index is None

        _assert_process_cpu_growth(
            lambda: documents.pdf_form_fields(data=small_pdf),
            lambda: documents.pdf_form_fields(data=large_pdf),
            factor=4,
            label="the form widget alias-resolution scaling pin",
        )

    @pytest.mark.timing
    def test_pdf_form_fields_widgets_and_pages_stay_near_linear(self) -> None:
        """Form fields, widgets, and pages all grow 4x (60 pages / 300 fields
        / 600 widgets -> 240 pages / 1,200 fields / 2,400 widgets) through
        `pdf_form_fields`. Widget `/P` placement resolves through one page
        index, so the work is O(P + F + W) and the growth stays near 4x while
        any per-widget page scan reads ~16x against the gate."""
        import tors.documents as documents
        from documents import generate_pdf_form_tree

        small_pdf = generate_pdf_form_tree(60, 300, 2)
        large_pdf = generate_pdf_form_tree(240, 1_200, 2)
        small_fields = documents.pdf_form_fields(data=small_pdf)
        large_fields = documents.pdf_form_fields(data=large_pdf)
        assert len(small_fields) == 300
        assert len(large_fields) == 1_200
        assert sum(len(field.widgets) for field in small_fields) == 600
        assert sum(len(field.widgets) for field in large_fields) == 2_400
        assert all(
            widget.page_index is not None and widget.bbox is not None
            for field in large_fields
            for widget in field.widgets
        )

        _assert_process_cpu_growth(
            lambda: documents.pdf_form_fields(data=small_pdf),
            lambda: documents.pdf_form_fields(data=large_pdf),
            factor=4,
            label="the form field and widget scaling pin",
        )

    @pytest.mark.timing
    def test_pdf_outline_shared_action_and_title_stay_near_linear(self) -> None:
        """Bookmarks referencing a shared action dictionary and a shared large
        title object must not deep-clone those targets per bookmark.

        Both the bookmark count and the shared dictionary/array sizes grow 4x
        (1,000 items / 500 entries -> 4,000 items / 2,000 entries). Cloning the
        shared target on every indirect resolution costs O(items x target_size)
        (~16x over a 4x step); request-scoped Arc sharing stays O(items + size).
        """
        import tors.documents as documents
        from documents import pdf_from_objects

        def build(item_count: int, entry_count: int) -> bytes:
            first_id = 5
            action_id = first_id + item_count
            title_id = action_id + 1
            objects: list[bytes] = [
                b"<< /Type /Catalog /Pages 2 0 R /Outlines 4 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
                b"<< /Type /Outlines /First 5 0 R >>",
            ]
            for index in range(item_count):
                oid = first_id + index
                nxt = f" /Next {oid + 1} 0 R" if index + 1 < item_count else ""
                title_entry = f"{title_id} 0 R" if index % 2 == 0 else f"(B{index})"
                objects.append(
                    f"<< /Title {title_entry} /A {action_id} 0 R{nxt} >>".encode("ascii")
                )
            extra = " ".join(f"/K{k} ({'x' * 32})" for k in range(entry_count))
            objects.append(
                f"<< /S /URI /URI (https://example.com/) {extra} >>".encode("ascii")
            )
            title_array = " ".join("0" for _ in range(entry_count))
            objects.append(f"[{title_array}]".encode("ascii"))
            return pdf_from_objects(objects)

        small_pdf = build(1_000, 500)
        large_pdf = build(4_000, 2_000)
        for raw, expected_count in ((small_pdf, 1_000), (large_pdf, 4_000)):
            items = documents.pdf_outlines(data=raw)
            assert len(items) == expected_count
            assert items[0].title == ""
            assert items[1].title == "B1"
            assert all(item.uri == "https://example.com/" for item in items)

        _assert_process_cpu_growth(
            lambda: documents.pdf_outlines(data=small_pdf),
            lambda: documents.pdf_outlines(data=large_pdf),
            factor=4,
            label="the shared outline action and title scaling pin",
        )

    @pytest.mark.timing
    def test_pdf_form_shared_appearance_stays_near_linear(self) -> None:
        """Widgets referencing one large shared `/AP` and multi-state `/AP /N`
        dictionary must neither deep-clone that dictionary nor rescan its state
        keys per widget.

        Widget count, shared `/AP` payload, and `/AP /N` state-key count all
        grow 4x (2,000 widgets / 400 KB / 25 non-Off states -> 8,000 widgets /
        1.6 MB / 100 non-Off states). Cloning `/AP` or rescanning `/AP /N` keys
        per widget costs O(widgets x target_size) and exhausts the node budget;
        request-scoped Arc sharing and state-key memoization stay O(widgets +
        states + payload_size).
        """
        import tors.documents as documents
        from documents import pdf_from_objects

        def build(widget_count: int, junk_size: int, state_count: int) -> bytes:
            first_widget = 6
            ap_id = first_widget + widget_count
            n_id = ap_id + 1
            kids = " ".join(f"{first_widget + i} 0 R" for i in range(widget_count))
            objects: list[bytes] = [
                b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
                b"<< /Fields [5 0 R] >>",
                f"<< /T (f) /FT /Btn /Kids [{kids}] >>".encode("ascii"),
            ]
            objects.extend(
                (
                    f"<< /Rect [0 0 10 10] /P 3 0 R /AS /State{state_count - 1:03d} "
                    f"/AP {ap_id} 0 R >>"
                    if idx == 0
                    else f"<< /Rect [0 0 10 10] /P 3 0 R /AP {ap_id} 0 R >>"
                ).encode("ascii")
                for idx in range(widget_count)
            )
            junk = "x" * junk_size
            objects.append(f"<< /N {n_id} 0 R /Junk ({junk}) >>".encode("ascii"))
            states = " ".join(f"/State{idx:03d} null" for idx in range(state_count))
            objects.append(f"<< /Off null {states} >>".encode("ascii"))
            return pdf_from_objects(objects)

        small_pdf = build(2_000, 400_000, 25)
        large_pdf = build(8_000, 1_600_000, 100)
        for raw, expected_widgets, active_state in (
            (small_pdf, 2_000, "State024"),
            (large_pdf, 8_000, "State099"),
        ):
            (field,) = documents.pdf_form_fields(data=raw)
            assert len(field.widgets) == expected_widgets
            assert field.widgets[0].page_index == 0
            assert field.widgets[0].on_state == active_state
            assert all(
                widget.page_index == 0 and widget.on_state == "State000"
                for widget in field.widgets[1:]
            )

        _assert_process_cpu_growth(
            lambda: documents.pdf_form_fields(data=small_pdf),
            lambda: documents.pdf_form_fields(data=large_pdf),
            factor=4,
            label="the shared form appearance scaling pin",
        )

    @pytest.mark.timing
    def test_deep_wide_form_hierarchy_with_shared_ancestors_stays_near_linear(
        self,
    ) -> None:
        """Deep, wide AcroForm hierarchies with a shared long ancestor name,
        indirect field references, and active `/AS` appearance states matching
        an indirect `/AP /N` dictionary scale 4x (80 -> 320 groups, 160 -> 640
        terminal fields) through `pdf_form_fields`. Shared ancestor-name
        handling, cached reference resolution, and memoized appearance-state
        lookup keep the work near-linear while preserving exact field names,
        widgets, and active-state output."""
        import tors.documents as documents

        small_pdf = _deep_wide_form_hierarchy(80)
        large_pdf = _deep_wide_form_hierarchy(320)
        for raw, groups in ((small_pdf, 80), (large_pdf, 320)):
            fields = documents.pdf_form_fields(data=raw)
            assert [field.name for field in fields] == _deep_wide_form_names(groups)
            assert len(fields) == groups * 2
            assert all(
                field.field_type == "text"
                and field.value is None
                and field.tooltip == "tip"
                and len(field.widgets) == 1
                and field.widgets[0].page_index == 0
                and field.widgets[0].bbox == (10.0, 20.0, 100.0, 20.0)
                and field.widgets[0].appearance_state == "State007"
                and field.widgets[0].on_state == "State007"
                for field in fields
            )

        _assert_process_cpu_growth(
            lambda: documents.pdf_form_fields(data=small_pdf),
            lambda: documents.pdf_form_fields(data=large_pdf),
            factor=4,
            label="the deep and wide form hierarchy scaling pin",
        )


# --- documents.detect_page_furniture: repeated headers and numeric folios ---
class TestDocumentsPageFurnitureScaling:
    @pytest.mark.timing
    def test_running_headers_and_numeric_footers_stay_linear(self) -> None:
        """2,048 -> 4,096 pages (4,096 -> 8,192 matched edge lines, 2x) with a
        repeated exact header and progressing numeric folio (`Page 1` through
        `Page N`) through `detect_page_furniture`: candidate extraction,
        numeric template matching, cluster evidence, and edge peeling each walk
        the pages once, so the growth stays near 2.0x per doubling against the
        3.0x gate while any quadratic template or edge scan trips it. Measured
        with thread CPU (`min_thread_cpu_ms`) through `first_clean_ratio` so
        ambient host load cannot skew this single-threaded CPU work."""
        import tors.documents as documents

        small_pages = _furniture_pages(2_048)
        large_pages = _furniture_pages(4_096)
        large_report = documents.detect_page_furniture(large_pages)
        assert large_report.page_count == 4_096
        bands = [
            (pattern.band, pattern.fingerprint, pattern.template)
            for pattern in large_report.patterns
        ]
        assert bands == [
            ("header", "exact", "acme corporation annual report"),
            ("footer", "numeric_template", "page #"),
        ]
        assert len(large_report.lines) == 8_192
        assert all(len(pattern.pages) == 4_096 for pattern in large_report.patterns)
        stripped = large_report.strip(large_pages)
        assert len(stripped) == 4_096
        assert stripped[0].startswith("Section ")
        assert "ACME Corporation Annual Report" not in stripped[0]
        assert "Page 1\n" not in stripped[0]
        assert "Page 4096" not in stripped[-1]

        def measure() -> tuple[float, float]:
            return (
                min_thread_cpu_ms(documents.detect_page_furniture, small_pages),
                min_thread_cpu_ms(documents.detect_page_furniture, large_pages),
            )

        def check(cpus: tuple[float, float]) -> None:
            _assert_linear_per_doubling(cpus[0], cpus[1], 2, LINEAR_GATE_PER_DOUBLING)

        first_clean_ratio(
            measure,
            check,
            samples=3,
            label="the page-furniture detection scaling pin",
            unit="ms CPU",
        )


# --- documents.html_links: nested anchors with interleaved formatting tags ---
class TestDocumentsHtmlLinksScaling:
    @pytest.mark.timing
    def test_nested_anchor_removal_stays_linear(self) -> None:
        """5,000 -> 10,000 nested anchor units (10,000 -> 20,000 anchors, 2x)
        through `html_links`: every unit places a special element and
        interleaved formatting frames above an open anchor before a nested
        anchor starts, driving the misnested-anchor middle-frame removal and
        `remove_open_anchor` on every unit. The frame and anchor bookkeeping
        stays near 2.0x per doubling against the 3.0x gate while rescanning
        accumulated document state per removal trips it. Measured with thread
        CPU (`min_thread_cpu_ms`) through `first_clean_ratio` so ambient host
        load cannot skew this single-threaded CPU work."""
        import tors.documents as documents

        small_html = _nested_anchor_html(5_000)
        large_html = _nested_anchor_html(10_000)
        result = documents.html_links(data=large_html)
        assert len(result.links) == 20_000
        assert (result.links[0].href, result.links[0].text) == ("/outer/0", "lead0")
        assert (result.links[1].href, result.links[1].text) == ("/inner/0", "inner0")
        assert (result.links[-1].href, result.links[-1].text) == (
            "/inner/9999",
            "inner9999",
        )
        assert not result.entries_truncated

        def measure() -> tuple[float, float]:
            return (
                min_thread_cpu_ms(lambda: documents.html_links(data=small_html)),
                min_thread_cpu_ms(lambda: documents.html_links(data=large_html)),
            )

        def check(cpus: tuple[float, float]) -> None:
            _assert_linear_per_doubling(cpus[0], cpus[1], 2, LINEAR_GATE_PER_DOUBLING)

        first_clean_ratio(
            measure,
            check,
            samples=3,
            label="the nested-anchor link-scan scaling pin",
            unit="ms CPU",
        )


# --- documents.html_extract: main-content filter and preflight ---
class TestDocumentsHtmlMainContentScaling:
    @pytest.mark.timing
    def test_main_content_with_boilerplate_exclusions_stays_linear(self) -> None:
        """4,000 -> 8,000 article paragraphs interleaved with excluded
        boilerplate blocks (8,000 -> 16,000 blocks, 2x) through
        `html_extract(..., main_content=True, exclude_tags=HTML_BOILERPLATE_TAGS)`:
        the exclusion pre-check, subtree filter, preflight over kept tokens,
        article selection, and Markdown render each scan the document once, so
        growth stays near 2.0x per doubling against the 3.0x gate while a
        per-paragraph rescan of the filtered output or preflight state trips
        it. Measured with thread CPU (`min_thread_cpu_ms`) through
        `first_clean_ratio` so ambient host load cannot skew this single-threaded
        CPU work."""
        import tors.documents as documents
        from tors.documents import HTML_BOILERPLATE_TAGS

        small_html = _boilerplate_article(4_000)
        large_html = _boilerplate_article(8_000)
        result = documents.html_extract(
            data=large_html, main_content=True, exclude_tags=HTML_BOILERPLATE_TAGS
        )
        assert result.title == "Quarterly Engineering Report"
        markdown = result.markdown
        assert "Paragraph 0:" in markdown
        assert "Paragraph 7999:" in markdown
        assert markdown.count("Paragraph ") == 8_000
        assert "Excluded sidebar note" not in markdown
        assert "Copyright 2026 Example Corp" not in markdown
        assert "window.analytics" not in markdown

        def measure() -> tuple[float, float]:
            return (
                min_thread_cpu_ms(
                    lambda: documents.html_extract(
                        data=small_html,
                        main_content=True,
                        exclude_tags=HTML_BOILERPLATE_TAGS,
                    )
                ),
                min_thread_cpu_ms(
                    lambda: documents.html_extract(
                        data=large_html,
                        main_content=True,
                        exclude_tags=HTML_BOILERPLATE_TAGS,
                    )
                ),
            )

        def check(cpus: tuple[float, float]) -> None:
            _assert_linear_per_doubling(cpus[0], cpus[1], 2, LINEAR_GATE_PER_DOUBLING)

        first_clean_ratio(
            measure,
            check,
            samples=3,
            label="the main-content boilerplate filter scaling pin",
            unit="ms CPU",
        )


# --- documents.document_structure: nested transcript markup ---
class TestDocumentsTranscriptStructureScaling:
    @pytest.mark.timing
    def test_vtt_and_srt_transcript_structure_stay_linear(self) -> None:
        """32,768 -> 65,536 cues (2x) through `document_structure` in both
        WebVTT and SRT. Every cue carries nested `<v Speaker><b>...</b></v>`
        markup, and every SRT cue adds an unterminated `<` line and an
        unterminated `{\\` override line. The tokenizer, speaker tracking, and
        payload assembly each walk a cue's bytes once, so both formats stay near
        2.0x per doubling against the 3.0x gate while any per-cue document
        rescan trips it. Measured with thread CPU (`min_thread_cpu_ms`) through
        `first_clean_ratio` so ambient host load cannot skew this single-threaded
        CPU work."""
        import tors.documents as documents

        small_vtt = _vtt_transcript(32_768)
        large_vtt = _vtt_transcript(65_536)
        small_srt = _srt_transcript(32_768)
        large_srt = _srt_transcript(65_536)

        vtt_payload = documents.document_structure(data=large_vtt, format="vtt").payload
        vtt_cues = vtt_payload.cues
        assert len(vtt_cues) == 65_536
        vtt_first = vtt_cues[0]
        assert (vtt_first.start_ms, vtt_first.end_ms) == (0, 1_100)
        assert vtt_first.speakers == ["Alice"]
        assert vtt_first.text == "Quarterly rollout plan and field risks 0"
        assert vtt_payload.unreadable_parts == []
        assert not vtt_payload.entries_truncated
        assert not vtt_payload.text_truncated

        srt_payload = documents.document_structure(data=large_srt, format="srt").payload
        srt_cues = srt_payload.cues
        assert len(srt_cues) == 65_536
        srt_first = srt_cues[0]
        assert (srt_first.start_ms, srt_first.end_ms) == (0, 1_100)
        assert srt_first.speakers == []
        assert "Quarterly rollout plan and field risks 0" in srt_first.text
        assert "Note <unclosed tag 0" in srt_first.text
        assert "Keep {\\pos(1,2 unclosed 0" in srt_first.text
        assert srt_payload.unreadable_parts == []
        assert not srt_payload.entries_truncated
        assert not srt_payload.text_truncated

        def vtt_measure() -> tuple[float, float]:
            return (
                min_thread_cpu_ms(
                    lambda: documents.document_structure(data=small_vtt, format="vtt")
                ),
                min_thread_cpu_ms(
                    lambda: documents.document_structure(data=large_vtt, format="vtt")
                ),
            )

        def srt_measure() -> tuple[float, float]:
            return (
                min_thread_cpu_ms(
                    lambda: documents.document_structure(data=small_srt, format="srt")
                ),
                min_thread_cpu_ms(
                    lambda: documents.document_structure(data=large_srt, format="srt")
                ),
            )

        def check(cpus: tuple[float, float]) -> None:
            _assert_linear_per_doubling(cpus[0], cpus[1], 2, LINEAR_GATE_PER_DOUBLING)

        first_clean_ratio(
            vtt_measure,
            check,
            samples=3,
            label="the WebVTT transcript structure scaling pin",
            unit="ms CPU",
        )
        first_clean_ratio(
            srt_measure,
            check,
            samples=3,
            label="the SRT transcript structure scaling pin",
            unit="ms CPU",
        )


def _furniture_pages(page_count: int) -> list[str]:
    """`page_count` pages with a repeated exact header, unique body lines,
    and a numeric folio progressing one page per page."""

    def token(value: int) -> str:
        letters = []
        for _ in range(4):
            letters.append(chr(ord("a") + value % 26))
            value //= 26
        return "".join(reversed(letters))

    pages = []
    for page_index in range(page_count):
        lines = ["ACME Corporation Annual Report"]
        for line_index in range(8):
            entry = token(page_index * 8 + line_index)
            lines.append(f"Section {entry} reviews operations item {entry} for the quarter.")
        lines.append(f"Page {page_index + 1}")
        pages.append("\n".join(lines) + "\n")
    return pages


def _nested_anchor_html(units: int) -> bytes:
    """`units` blocks each opening an outer anchor around formatting frames
    and a special element that carries a nested anchor, so the nested-anchor
    rule tombstones the outer frame and removes its open anchor."""
    parts = ["<!DOCTYPE html><html><head><title>Nested anchors</title></head><body>"]
    for index in range(units):
        parts.append(
            f'<div><a href="/outer/{index}"><b><i>lead{index}'
            f'<p><a href="/inner/{index}">inner{index}</a></p></i></b></a></div>'
        )
    parts.append("</body></html>")
    return "".join(parts).encode("ascii")


def _boilerplate_article(paragraph_count: int) -> bytes:
    """`paragraph_count` article paragraphs interleaved with excluded sidebar
    blocks, wrapped in navigation, footer, and script boilerplate."""
    parts = [
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
        "<title>Quarterly Engineering Report</title></head><body>",
        '<header><nav><a href="/home">Home</a><a href="/news">News</a></nav></header>',
        "<main><article><h1>Quarterly Engineering Report</h1>",
    ]
    for index in range(paragraph_count):
        parts.append(
            f"<p>Paragraph {index}: the quarterly inspection found no structural "
            "defects in the east span, and crews scheduled routine bearing service "
            "for next month while readings stayed within tolerance across every "
            "monitored sensor.</p>"
            f"<aside><p>Excluded sidebar note {index}: subscribe to the newsletter "
            "for more coverage.</p></aside>"
        )
    parts.append(
        "</article></main><footer><p>Copyright 2026 Example Corp</p></footer>"
        '<script>window.analytics = "excluded script payload";</script></body></html>'
    )
    return "".join(parts).encode("ascii")


def _transcript_timestamp(milliseconds: int, separator: str) -> str:
    hours, remainder = divmod(milliseconds, 3_600_000)
    minutes, remainder = divmod(remainder, 60_000)
    seconds, millis = divmod(remainder, 1_000)
    return f"{hours:02}:{minutes:02}:{seconds:02}{separator}{millis:03}"


def _vtt_transcript(cue_count: int) -> bytes:
    """`cue_count` WebVTT cues with nested voice and formatting markup."""
    parts = ["WEBVTT\n\nNOTE\nQuarterly sync transcript.\n\n"]
    for index in range(cue_count):
        start = index * 1_200
        end = start + 1_100
        parts.append(
            f"{_transcript_timestamp(start, '.')} --> "
            f"{_transcript_timestamp(end, '.')}\n"
            f"<v Alice><b>Quarterly rollout plan</b> and "
            f"<i>field risks {index}</i></v>\n\n"
        )
    return "".join(parts).encode("ascii")


def _srt_transcript(cue_count: int) -> bytes:
    """`cue_count` SRT cues with nested voice and formatting markup plus
    unterminated angle-tag and brace-override lines."""
    parts = []
    for index in range(cue_count):
        start = index * 1_200
        end = start + 1_100
        parts.append(
            f"{index + 1}\n"
            f"{_transcript_timestamp(start, ',')} --> "
            f"{_transcript_timestamp(end, ',')}\n"
            f"<v Alice><b>Quarterly rollout plan</b> and "
            f"<i>field risks {index}</i></v>\n"
            f"Note <unclosed tag {index}\n"
            f"Keep {{\\pos(1,2 unclosed {index}\n\n"
        )
    return "".join(parts).encode("ascii")


# The scaling fixtures below lay their content out on a page of FIXED extent and
# grow it downwards (or, for the rotated page, rightwards). Growing the page with
# the content moves the engine's page-relative heuristics too, so a pair built
# that way differs in more than its content and the shape under test would drift
# in and out of the detector's evidence by accident. The fixed extent is also the
# ceiling on how large a pair can be: a cell sizes its 4x pair to fit the page it
# draws on while keeping the smaller side above a few tenths of a millisecond.
_ANALYSIS_PAGE_HEIGHT = 40_000
_ANALYSIS_LANDSCAPE_WIDTH = 20_000


def _alternating_wrapped_table_bands(bands: int) -> bytes:
    """`bands` table bands stacked down one tall page, alternating between a
    three-column table whose description wraps onto a second line and a
    four-column table with its own widths. Each band opens a schema of its own,
    so the decomposition never merges two of them."""
    from documents import generate_pdf_layout

    ops: list[str] = []
    baseline = _ANALYSIS_PAGE_HEIGHT - 40
    for band in range(bands):
        for row in range(8):
            if band % 2 == 0:
                columns: tuple[int, ...] = (50, 340, 420)
                cells = (
                    f"HVAC rooftop unit replacement works phase {band}"
                    if row % 2 == 0
                    else f"Controls upgrade package {band}",
                    f"{1200 + row},000" if row % 2 == 0 else "",
                    f"${1000 + row * 100},000" if row % 2 == 0 else "",
                )
            else:
                columns = (50, 300, 380, 480)
                cells = (
                    f"Window resealing and glazing works {band}",
                    f"{3200 + row}",
                    f"${180 + row},000",
                    "March",
                )
            baseline -= 12
            for column, text in zip(columns, cells, strict=True):
                if text:
                    ops.append(f"BT /F1 10 Tf {column} {baseline} Td ({text}) Tj ET")
        baseline -= 36
    return generate_pdf_layout(
        "\n".join(ops).encode("ascii"), mediabox=f"[0 0 612 {_ANALYSIS_PAGE_HEIGHT}]"
    )


def _wide_schedule(rows: int) -> bytes:
    """`rows` rows of a twelve-column schedule of single short cells."""
    from documents import generate_pdf_layout

    ops = [
        f"BT /F1 10 Tf {16 + 40 * column} {_ANALYSIS_PAGE_HEIGHT - 20 - 12 * row} "
        f"Td ({'area' if column == 0 else '1'}) Tj ET"
        for row in range(rows)
        for column in range(12)
    ]
    return generate_pdf_layout(
        "\n".join(ops).encode("ascii"), mediabox=f"[0 0 612 {_ANALYSIS_PAGE_HEIGHT}]"
    )


def _rotated_two_column_page(rows: int) -> bytes:
    """`rows` rows of two-column prose drawn a quarter turn down a `/Rotate 90`
    landscape page, so the columns read upright on the display."""
    import documents

    ops = [
        documents.pdf_sideways_run(
            f"{side} column body line number {row}",
            x=x,
            baseline=_ANALYSIS_LANDSCAPE_WIDTH - 20 - 12 * row,
            page_width=_ANALYSIS_LANDSCAPE_WIDTH,
        )
        for row in range(rows)
        for side, x in (("left", 50), ("right", 400))
    ]
    return documents.generate_pdf_layout(
        "\n".join(ops).encode("ascii"),
        mediabox=f"[0 0 {_ANALYSIS_LANDSCAPE_WIDTH} 700]",
        rotate=90,
    )


def _stacked_table_bands(bands: int) -> bytes:
    """`bands` short table bands stacked down one tall page, alternating between
    a four-column and a two-column schema."""
    from documents import generate_pdf_layout

    ops: list[str] = []
    baseline = _ANALYSIS_PAGE_HEIGHT - 40
    for band in range(bands):
        if band % 2 == 0:
            columns: tuple[int, ...] = (50, 340, 420, 480)
            cells = (f"Area name {band}", "12,500", "$450,000", "March")
        else:
            columns = (50, 330)
            cells = (f"Area name {band}", "12")
        for _ in range(4):
            baseline -= 12
            for column, text in zip(columns, cells, strict=True):
                ops.append(f"BT /F1 10 Tf {column} {baseline} Td ({text}) Tj ET")
        baseline -= 30
    return generate_pdf_layout(
        "\n".join(ops).encode("ascii"), mediabox=f"[0 0 612 {_ANALYSIS_PAGE_HEIGHT}]"
    )


def _over_cap_grid(rows: int) -> bytes:
    """`rows` rows of an eighteen-column grid: one column past the sixteen-column
    table cap, so the page declines the moment a row is measured."""
    from documents import generate_pdf_layout

    ops = [
        f"BT /F1 10 Tf {16 + 31 * column} {_ANALYSIS_PAGE_HEIGHT - 20 - 12 * row} "
        f"Td ({'area' if column == 0 else '1'}) Tj ET"
        for row in range(rows)
        for column in range(18)
    ]
    return generate_pdf_layout(
        "\n".join(ops).encode("ascii"), mediabox=f"[0 0 612 {_ANALYSIS_PAGE_HEIGHT}]"
    )


def _banner_text(cycle: int) -> str:
    """The long crossing banner each banner-and-prose block opens with."""
    return (
        f"Section {cycle:02}: Quarterly Transformer Reliability and Fleet "
        "Maintenance Review Summary"
    )


def _banner_and_prose_lines(cycles: int, prose_rows: int = 5) -> list[str]:
    """The exact visual reading-order lines for one banner-and-prose page."""
    lines: list[str] = []
    for cycle in range(cycles):
        lines.append(_banner_text(cycle))
        lines.extend(["quarterly engineering report"] * prose_rows)
    return lines


def _banner_and_prose_page(cycles: int, prose_rows: int = 5) -> bytes:
    """One fixed-height page carrying `cycles` blocks of a long crossing
    banner over five single-column prose rows: the multi-band prose shape the
    per-band verification shortcut must keep linear."""
    from documents import generate_pdf_layout

    ops: list[str] = []
    baseline = _ANALYSIS_PAGE_HEIGHT - 40
    for cycle in range(cycles):
        ops.append(
            f"BT /F1 12 Tf 20 {baseline} Td ({_banner_text(cycle)}) Tj ET"
        )
        baseline -= 12
        for _ in range(prose_rows):
            ops.append(
                f"BT /F1 10 Tf 50 {baseline} Td (quarterly engineering report) Tj ET"
            )
            baseline -= 12
    return generate_pdf_layout(
        "\n".join(ops).encode("ascii"), mediabox=f"[0 0 612 {_ANALYSIS_PAGE_HEIGHT}]"
    )


_DEEP_FORM_ROOT = "r" * 128


def _deep_wide_form_names(groups: int, subgroups_per_group: int = 2) -> list[str]:
    """The exact field names emitted for a wide, deep form hierarchy."""
    return [
        f"{_DEEP_FORM_ROOT}.group{group:03}.sub{group * subgroups_per_group + sub:03}"
        for group in range(groups)
        for sub in range(subgroups_per_group)
    ]


def _deep_wide_form_hierarchy(groups: int, subgroups_per_group: int = 2) -> bytes:
    """A wide, deep AcroForm hierarchy sharing one long root ancestor name:
    a root field, `groups` titled containers, `subgroups_per_group` titled
    containers per group, and one untitled terminal widget per subgroup.
    Every leaf uses indirect copies of its field attributes, and its active
    `/AS` matches a state in the shared indirect `/AP /N` dictionary."""
    from documents import pdf_from_objects

    first_group = 17
    subgroup_count = groups * subgroups_per_group
    first_subgroup = first_group + groups
    first_leaf = first_subgroup + subgroup_count
    group_refs = " ".join(f"{first_group + group} 0 R" for group in range(groups))
    objects: list[bytes] = [
        b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        b"<< /Fields [5 0 R] >>",
        (
            "<< /T 6 0 R /FT 7 0 R /Ff 8 0 R "
            f"/Kids [{group_refs}] >>"
        ).encode("ascii"),
        f"({_DEEP_FORM_ROOT})".encode("ascii"),
        b"/Tx",
        b"0",
        b"/State007",
        b"<< /N 11 0 R >>",
        (
            b"<< /Off null /State000 null /State001 null /State002 null "
            b"/State003 null /State004 null /State005 null /State006 null "
            b"/State007 null >>"
        ),
        b"10",
        b"20",
        b"110",
        b"40",
        b"(tip)",
    ]
    for group in range(groups):
        subgroup_refs = " ".join(
            f"{first_subgroup + group * subgroups_per_group + sub} 0 R"
            for sub in range(subgroups_per_group)
        )
        objects.append(
            f"<< /T (group{group:03}) /Kids [{subgroup_refs}] >>".encode("ascii")
        )
    for sub in range(subgroup_count):
        objects.append(
            f"<< /T (sub{sub:03}) /Kids [{first_leaf + sub} 0 R] >>".encode("ascii")
        )
    for _ in range(subgroup_count):
        objects.append(
            b"<< /TU 16 0 R /Rect [12 0 R 13 0 R 14 0 R 15 0 R] /P 3 0 R "
            b"/AS 9 0 R /AP 10 0 R >>"
        )
    return pdf_from_objects(objects)

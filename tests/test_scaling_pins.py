"""Scaling pins for the hot paths the suite had not yet pinned: one
growth-ratio cell per (surface, adversarial shape) that had NO scaling
pin when the superlinear-defect wave (#91 #92 #101 #102 #111) landed.
The pattern is test_chunk_text_overlap_scaling.py's, simplified to its
two-size core: each cell times a small size n and a large one (2n or
4n) with min-of-samples walls after a warmup and asserts the growth
ratio stays below the complexity class's bound with a generous margin
— a linear path doubles ~2.0-2.3x per doubling on a quiet box, so the
3.0x-per-doubling gate (the parity suite's own C1 wording: "doubling
... less than triples") sits ~1.3x above the measured band while any
quadratic (4x per doubling) blows straight through it. Ratios are
wall-clock only, never absolute times, so a shared-runner slowdown
inflates both sizes together.

Every shape below is one of the documented defect classes: PEM-flood
and escape-dense scrub_pii (#92's shape, fixed and now pinned),
separator-heavy chunk_hierarchical hierarchies (#103's neighborhood),
traceback-shaped scrub_log_text corpora (the parity suite's C1 pin
covers the userinfo fail-chain; this adds the DETAIL/traceback shape),
deep and wide repair_json schemas (#113's neighborhood; the WIDE axis
is deliberately xfail — see the class docstring), match-dense
replace_many (#101's surface, unmasked), deeply-nested documents HTML,
and the retrieval trio at their documented cost ceilings (#91's
neighborhood).

Every cell below carries the ``timing`` marker: each one is a wall-clock
ratio band, a load-sensitive measurement cell by the marker's own
definition regardless of how small its two walls are -- magnitude is not
a reason to expose per-PR legs to scheduler noise.
"""

from __future__ import annotations

import itertools
import json
from time import monotonic

import pytest

import tors
from loop_harness import first_clean

# The growth gate per doubling: a linear path measures ~2.0-2.3x on a
# quiet box (the chunk_text pin's own post-fix band: 2.03-2.26x); 3.0x
# is ~1.3x above that band while a quadratic's 4x trips it. Shaped
# cells whose measured band runs higher carry their own gate with the
# band recorded in the docstring.
LINEAR_GATE_PER_DOUBLING = 3.0


def _min_wall_ms(fn, *, samples: int = 5) -> float:
    """Min-of-N wall milliseconds after one warmup call: the fastest of
    several draws approximates the uncontended cost, the measurement
    discipline test_chunk_text_overlap_scaling.py's _min_wall_ms and
    test_performance.py's timing cells share."""
    fn()
    best = float("inf")
    for _ in range(samples):
        started = monotonic()
        fn()
        best = min(best, monotonic() - started)
    return best * 1e3


def _assert_linear_per_doubling(small_ms: float, large_ms: float, factor: int, gate: float) -> None:
    """The shared ratio assert: the large wall must stay under the gate
    per doubling of the input. factor is the large/small SIZE ratio."""
    import math

    doublings = math.log2(factor)
    allowed = gate**doublings
    assert large_ms < allowed * small_ms, (
        f"cost grew {small_ms:.2f}ms -> {large_ms:.2f}ms for a {factor}x input "
        f"({large_ms / small_ms:.2f}x, allowed {allowed:.1f}x at {gate:.1f}x per "
        "doubling): the path grew superlinear in the input"
    )


# --- chunk_hierarchical: separator-heavy custom hierarchies ------------------------
#
# The LangChain-pattern surface takes ANY caller literal list; a list of
# alphabet literals that all match dense "ab"-run text at high rates is
# the adversarial shape (repeats, overlaps, prefix chains), the one where
# per-level match rescans would show a superlinear add-on.


def _chunk_hier_shape(n: int) -> list[tuple[int, int]]:
    text = "ab" * n
    separators = ["a", "ab", "ba", "abab", "b"]
    return tors.chunk_hierarchical(text, 64, separators=separators, overlap=8)


class TestChunkHierarchicalSeparatorScaling:
    @pytest.mark.timing
    def test_separator_heavy_lists_stay_linear(self) -> None:
        """Dense-match separators (every list entry matches most
        positions) at 10k -> 40k codepoints (4x): measured 0.2ms ->
        0.6ms, ratio 4.2 (linear; 2.05x per doubling), gate 3.0x per
        doubling. A per-window rescan of the separator list (the
        quadratic shape #102's cousin) measures ~4x per doubling here."""
        small, large = _min_wall_ms(lambda: _chunk_hier_shape(10_000)), _min_wall_ms(
            lambda: _chunk_hier_shape(40_000)
        )
        _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)


# --- scrub_pii: PEM flood + escape-dense text --------------------------------------
#
# #92's flood shape: every header a different algorithm word (the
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
        small, large = (
            _min_wall_ms(lambda: tors.scrub_pii(_pem_flood(25_000))),
            _min_wall_ms(lambda: tors.scrub_pii(_pem_flood(100_000))),
        )
        _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)

    @pytest.mark.timing
    def test_escape_dense_text_stays_linear(self) -> None:
        """\\uXXXX-escaped prose with keys sprinkled every 97 units — the
        #100 shape the boundary rule must answer per position. 25k ->
        100k escapes (4x): measured 3.0ms -> 12.5ms, ratio 4.1 (linear;
        ~2.03x per doubling), gate 3.0x per doubling."""
        def shape(n: int) -> str:
            pieces = []
            for i in range(n):
                pieces.append("\\u%04x" % (0x41 + (i % 26)))
                if i % 97 == 0:
                    pieces.append("sk-abcdefghijklmnopqrstuvwx")
            return "".join(pieces)

        small, large = (
            _min_wall_ms(lambda: tors.scrub_pii(shape(25_000))),
            _min_wall_ms(lambda: tors.scrub_pii(shape(100_000))),
        )
        _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)


# --- scrub_secrets: octal-escape near-miss -----------------------------------------
#
# The legacy-hex lane asks the shared escape gate about every digit. The
# octal arm must not re-walk the whole preceding run at each position.


class TestScrubSecretsEscapeScaling:
    @pytest.mark.timing
    def test_octal_near_miss_run_stays_linear(self) -> None:
        def shape(n: int) -> str:
            return "\\" + "1" * n

        small, large = (
            _min_wall_ms(lambda: tors.scrub_secrets(shape(10_000))),
            _min_wall_ms(lambda: tors.scrub_secrets(shape(40_000))),
        )
        _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)

    @pytest.mark.timing
    @pytest.mark.parametrize("surface", ["secrets", "pii"])
    @pytest.mark.parametrize(
        "unit",
        ["pat.", "SG.", "whsec_.", "github_pat_."],
        ids=["pat", "SG", "whsec", "github_pat"],
    )
    def test_vendor_prefix_floods_stay_linear(self, surface: str, unit: str) -> None:
        def shape(n: int) -> str:
            # The dot forces every prefixed candidate to fail its tail;
            # without it the underscore-bearing heads form one long match.
            return unit * n

        def scrub(text: str) -> str:
            if surface == "secrets":
                return tors.scrub_secrets(text, "all")
            return tors.scrub_pii(text, ["api_keys"])

        small, large = (
            _min_wall_ms(lambda: scrub(shape(5_000))),
            _min_wall_ms(lambda: scrub(shape(20_000))),
        )
        _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)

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

        def shape(n: int) -> str:
            return unit * n

        small, large = (
            _min_wall_ms(lambda: tors.scrub_secrets(shape(1_000), rules)),
            _min_wall_ms(lambda: tors.scrub_secrets(shape(4_000), rules)),
        )
        _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)

    @pytest.mark.timing
    def test_truncated_pem_flood_stays_linear(self) -> None:
        def shape(n: int) -> str:
            return "-----BEGIN PRIVATE KEY-----\n" * n

        def scrub(text: str) -> str:
            return tors.scrub_secrets(text, ["pem_key", "pem_key_truncated"])

        small, large = (
            _min_wall_ms(lambda: scrub(shape(2_000))),
            _min_wall_ms(lambda: scrub(shape(8_000))),
        )
        _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)


# --- scrub_log_text: traceback-shaped corpora --------------------------------------
#
# The parity suite's C1 pin covers the userinfo fail-chain; this cell
# pins the OTHER corpus shape the chain's DETAIL rule walks: repr-flattened
# traceback frames, one DSN-bearing exception per unit.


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
        small, large = (
            _min_wall_ms(lambda: tors.scrub_log_text(_traceback_corpus(12_000))),
            _min_wall_ms(lambda: tors.scrub_log_text(_traceback_corpus(48_000))),
        )
        _assert_linear_per_doubling(small, large, 4, 2.5)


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
        small = _min_wall_ms(lambda: tors.repair_json_loads("{}", schema=_deep_schema(40)))
        large = _min_wall_ms(lambda: tors.repair_json_loads("{}", schema=_deep_schema(80)))
        _assert_linear_per_doubling(small, large, 2, LINEAR_GATE_PER_DOUBLING)

    @pytest.mark.timing
    def test_wide_schema_stays_linear_in_properties(self) -> None:
        """GREEN since the F3 fix landed (the lazy schema-side property
        index + the document-side EntryIndex in json_schema_impl.rs): the
        per-key alignment scans became lookups. Pre-fix this cell measured
        ~4-4.6x per doubling (quadratic) at 2500 -> 40000 properties;
        post-fix ~2.1-2.3x per doubling, byte-identical output."""
        """The WIDE axis: a properties map scaling with the document's
        keys (the natural schema+doc shape) at 2500 -> 5000 properties
        (2x). Currently RED — see the xfail reason; this cell is the
        pin that goes green the day the quadratic is fixed."""
        def shape(w: int) -> None:
            schema = {
                "type": "object",
                "properties": {f"k{i}": {"type": "string"} for i in range(w)},
            }
            doc = json.dumps({f"k{i}": f"v{i}" for i in range(w)})
            tors.repair_json_loads(doc, schema=schema)

        small, large = _min_wall_ms(lambda: shape(2_500)), _min_wall_ms(lambda: shape(5_000))
        _assert_linear_per_doubling(small, large, 2, LINEAR_GATE_PER_DOUBLING)


# --- replace_many: match-dense inputs ----------------------------------------------


class TestReplaceManyMatchDenseScaling:
    @pytest.mark.timing
    def test_match_dense_input_stays_linear(self) -> None:
        """Every position a match (two keys, short values — the
        time-class shape of #101's surface, unmasked; the memory class
        is the guards' job, tests/test_memory_spike_guards.py). 50k ->
        200k keys (4x): measured 3.6ms -> 14.1ms, ratio 3.9 (linear;
        ~1.98x per doubling), gate 3.0x per doubling."""
        def shape(n: int) -> str:
            return tors.replace_many("ab" * n, {"a": "x", "b": "yy"})

        small, large = _min_wall_ms(lambda: shape(50_000)), _min_wall_ms(lambda: shape(200_000))
        _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)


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

        def shape(depth: int) -> str:
            body = (
                b"<html><body>" + b"<div>" * depth + b"payload text here" + b"</div>" * depth
                + b"</body></html>"
            )
            return documents.to_text(data=body, format="html")

        small, large = _min_wall_ms(lambda: shape(500), samples=5), _min_wall_ms(
            lambda: shape(2000), samples=5
        )
        _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)

    @pytest.mark.timing
    def test_backtick_runs_stay_linear(self) -> None:
        """#111's shape: backtick runs of increasing length, each followed
        by a letter, through the documents Auto/HTML lane. GREEN since the
        near-linear closer index (`index_backtick_runs` + binary-search
        `find_equal_run`, #111's fix): per INPUT BYTE the cost is flat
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

        def shape(runs: int) -> str:
            body = (
                b"<html><body><p>"
                + b"".join((b"`" * k + b"x") for k in range(1, runs))
                + b"</p></body></html>"
            )
            return documents.to_text(data=body, format="html")

        small, large = _min_wall_ms(lambda: shape(200), samples=3), _min_wall_ms(
            lambda: shape(400), samples=3
        )
        _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)


# --- the retrieval trio at their documented ceilings -------------------------------


def _tokens(n: int) -> str:
    return " ".join(f"w{t % 997}" for t in range(n))


class TestRetrievalCeilingScaling:
    """minhash_signature's documented cost is O(tokens x shingle_size)
    under the token-hash budget (past it: ValueError — the #91 fix's own
    contract, pinned corpus-side); tf_idf/bm25_rank recompute corpus
    statistics per call, documented as linear in total corpus tokens.
    Each axis is pinned at its ceiling shape."""

    @pytest.mark.timing
    def test_minhash_tokens_axis_stays_linear(self) -> None:
        """20k -> 40k tokens at shingle_size=1000 (2x; both inside the
        2^26 token-hash budget): measured 108ms -> 217ms, ratio 2.0
        (linear), gate 3.0x per doubling. The pre-#91 shape (a fillable
        shingle re-hashing the whole window per token) grows with the
        PRODUCT of the axes, not either alone."""
        small = _min_wall_ms(
            lambda: tors.minhash_signature(_tokens(20_000), num_perm=8, shingle_size=1000)
        )
        large = _min_wall_ms(
            lambda: tors.minhash_signature(_tokens(40_000), num_perm=8, shingle_size=1000)
        )
        _assert_linear_per_doubling(small, large, 2, LINEAR_GATE_PER_DOUBLING)

    @pytest.mark.timing
    def test_minhash_shingle_axis_stays_linear(self) -> None:
        """shingle_size 1000 -> 2000 at 20k tokens (2x, both inside the
        budget): measured 107ms -> 206ms, ratio 1.9 (linear), gate 3.0x
        per doubling."""
        small = _min_wall_ms(
            lambda: tors.minhash_signature(_tokens(20_000), num_perm=8, shingle_size=1000)
        )
        large = _min_wall_ms(
            lambda: tors.minhash_signature(_tokens(20_000), num_perm=8, shingle_size=2000)
        )
        _assert_linear_per_doubling(small, large, 2, LINEAR_GATE_PER_DOUBLING)

    @pytest.mark.timing
    def test_tfidf_corpus_axis_stays_linear(self) -> None:
        """100 -> 200 documents x 500 words (2x in total tokens):
        measured 21ms -> 43ms, ratio 2.0, gate 3.0x per doubling."""
        def shape(docs: int) -> list:
            corpus = [
                " ".join(f"w{d % 50}_{t % 500}" for t in range(500)) for d in range(docs)
            ]
            return tors.tf_idf(corpus)

        small, large = _min_wall_ms(lambda: shape(100)), _min_wall_ms(lambda: shape(200))
        _assert_linear_per_doubling(small, large, 2, LINEAR_GATE_PER_DOUBLING)

    @pytest.mark.timing
    def test_bm25_corpus_axis_stays_linear(self) -> None:
        """The bm25 twin of the tf_idf pin: measured 12ms -> 26ms for
        100 -> 200 documents x 500 words, ratio 2.1, gate 3.0x per
        doubling."""
        def shape(docs: int) -> list:
            corpus = [
                " ".join(f"w{d % 50}_{t % 500}" for t in range(500)) for d in range(docs)
            ]
            return tors.bm25_rank("w0_1 w1_2", corpus)

        small, large = _min_wall_ms(lambda: shape(100)), _min_wall_ms(lambda: shape(200))
        _assert_linear_per_doubling(small, large, 2, LINEAR_GATE_PER_DOUBLING)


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
        1.26ms -> 5.72ms, ratio 4.6 (~2.15x per doubling, ambient load
        ~5-20; the box's large-dict cache-miss band sits ~2.2-2.4x per
        doubling; a pure-Python dict walk over the same shapes measures
        the same), gate 3.0x per doubling. A per-list rescan of the
        accumulated id table (the quadratic shape) would measure ~4x per
        doubling here."""
        small, large = (
            _min_wall_ms(lambda: tors.rank_fuse(_fusion_lists(10_000))),
            _min_wall_ms(lambda: tors.rank_fuse(_fusion_lists(40_000))),
        )
        _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)

    @pytest.mark.timing
    def test_weighted_rank_fuse_stays_linear_in_total_list_length(self) -> None:
        """The weighted spelling over the same shape as the unweighted
        pin above, at the recalibrated in-scale span (100k -> 400k total
        entries across 5 lists, one weight per list; the 10k small side
        is sub-scheduler-slice and kept a clean floor under co-tenant
        load while the large side's draws hit bursts -- the exact
        asymmetric-preemption skew this file's recalibrated cells
        document, and the one that reddened this cell in-suite once).
        The weighted pass is the same detach with a multiply per vote,
        so the linear class carries over; the gate is this file's own
        3.5x-per-doubling idiom for a band that runs higher: at this
        span the box's large-dict cache-miss band measures ~2.85-3.1x
        per doubling (quiet: 15-16ms -> 124-141ms, ratios 7.8-9.14x per
        4x, ambient load ~5-20), which no 3.0x-per-doubling gate admits;
        3.5x (12.25x per 4x) sits ~35% above the worst observed honest
        window while a quadratic's 16x per 4x still blows through. Load
        robustness (tests/loop_harness.py): the ratio is
        load-independent, so the cell passes on the first clean window
        over up to 3. A per-list rescan of the id table would measure
        ~4x per doubling here."""
        weights = [2.0, 1.0, 1.0, 1.0, 0.5]

        def measure() -> tuple[float, float]:
            return (
                _min_wall_ms(lambda: tors.rank_fuse(_fusion_lists(100_000), weights=weights)),
                _min_wall_ms(lambda: tors.rank_fuse(_fusion_lists(400_000), weights=weights)),
            )

        def check(walls: tuple[float, float]) -> None:
            small, large = walls
            _assert_linear_per_doubling(small, large, 4, 3.5)

        first_clean(measure, check, samples=3, label="the weighted rank_fuse scaling pin")

    @pytest.mark.timing
    def test_ndcg_at_k_stays_linear_in_ranking_length(self) -> None:
        """100k -> 400k ranked ids (4x; the relevant set scales with it):
        the membership walk is a constant number of set ops per id, the
        detached arithmetic tail is O(n), gate 3.0x per doubling.
        Recalibrated (was 25k -> 100k): sustained-2x-plus co-tenant load
        drove the 100k wall to ~41ms (memory-band-bound large-set
        cache-miss band, ~2.3x its quiet 18.3ms) while the 25k side kept
        a clean ~3.4ms floor -- the ratio read 12.4x in every window
        against the 9x gate, the exact sub-slice-floor skew
        test_chunk_text_overlap_scaling.py documented ("the 50k base it
        used to time was ~1.1ms, sub-slice, and a deliberately starved
        run reddened the cell through exactly that skew"). Both sides
        now time multi-slice memory-bound floors (measured quiet:
        ~18ms -> ~85ms, ratio ~4.7, ~2.3x per doubling) whose
        asymmetric-preemption windows amortize, so the ratio stays
        in band under the same load. The quadratic red side (~16x per
        4x) still fails the 9x gate by far."""
        def shape(n: int) -> float:
            ranked = [f"id_{i}" for i in range(n)]
            relevant = {ranked[i] for i in range(0, n, 3)}
            return tors.ndcg_at_k(ranked, relevant)

        def measure() -> tuple[float, float]:
            return _min_wall_ms(lambda: shape(100_000)), _min_wall_ms(lambda: shape(400_000))

        def check(walls: tuple[float, float]) -> None:
            small, large = walls
            _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)

        first_clean(measure, check, samples=3, label="the ndcg_at_k scaling pin")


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
        Measured 1.9-2.2ms -> 8-9ms across the methods, ratios 4.0-4.6
        (~2.0-2.2x per doubling, ambient load ~2-4), gate 3.0x per
        doubling. A per-list rescan of the id table (the quadratic
        shape) would measure ~4x per doubling here."""
        def measure() -> list[tuple[float, float]]:
            return [
                (
                    _min_wall_ms(lambda m=m: tors.score_fuse(_scored_lists(10_000), method=m)),
                    _min_wall_ms(lambda m=m: tors.score_fuse(_scored_lists(40_000), method=m)),
                )
                for m in ("combmnz", "borda", "linear")
            ]

        def check(walls: list[tuple[float, float]]) -> None:
            for small, large in walls:
                _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)

        first_clean(measure, check, samples=3, label="the score_fuse scaling pin")


# --- ground_sentences / grounding_coverage: the grounding batch -------------
#
# ground_sentences' documented cost is O(sentences x rouge_w DP): the total
# DP work is |Q| x N (N = the text's tokens, capped at 16384), linear in the
# text at a bounded query width. grounding_coverage's documented cost is the
# classic O(|S| x |T|) weighted-LCS DP (its own docs): time grows with the
# PRODUCT of the operands, memory with the MINIMUM (two rows, never an n*m
# matrix), the product axis is pinned at its documented 4x-per-doubling
# band, the one-sided axis (doubling one operand only) at the linear gate.


def _ground_sentences_shape(tokens: int) -> object:
    text = ("Word. " * (tokens // 2))[:-1]
    return tors.ground_sentences(text, "word")


def _coverage_shape(tokens: int) -> float:
    return tors.grounding_coverage(("word " * tokens)[: 4 * tokens], ("word " * tokens))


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
        now time multi-slice floors that inflate together. Load
        robustness (tests/loop_harness.py): a real per-sentence rescan
        holds the ratio in every measurement window, so the cell passes
        on the first clean window over up to 3."""
        def measure() -> tuple[float, float]:
            small = _min_wall_ms(lambda: _ground_sentences_shape(32_000), samples=5)
            large = _min_wall_ms(lambda: _ground_sentences_shape(64_000), samples=5)
            return small, large

        def check(walls: tuple[float, float]) -> None:
            small, large = walls
            _assert_linear_per_doubling(small, large, 2, LINEAR_GATE_PER_DOUBLING)

        first_clean(measure, check, samples=3, label="the ground_sentences scaling pin")

    @pytest.mark.timing
    def test_coverage_one_sided_doubling_stays_linear(self) -> None:
        """Doubling the TEXT (the candidate stream) at a fixed source:
        the DP's rows double, the width is fixed (measured ~2x, gate 3.0x
        per doubling."""
        source = "word " * 4_000
        small = _min_wall_ms(lambda: tors.grounding_coverage(source, "word " * 2_000))
        large = _min_wall_ms(lambda: tors.grounding_coverage(source, "word " * 4_000))
        _assert_linear_per_doubling(small, large, 2, LINEAR_GATE_PER_DOUBLING)

    @pytest.mark.timing
    def test_coverage_two_sided_doubling_stays_at_the_product(self) -> None:
        """Doubling BOTH operands (4x the DP cells): measured ~13ms ->
        ~59ms (~4.4x), gate 5.0x per doubling, the documented
        quadratic-product time class, pinned so an accidental CUBIC
        formulation (per-cell reallocation, an n·m matrix) blows through.
        Recalibrated (was 2k -> 4k): the per-cell powf table made those
        walls sub-scheduler-slice (~2.7ms on the small side), so the
        ratio read noise (5.02x observed); both sides now time
        multi-slice floors that inflate together."""
        small = _min_wall_ms(lambda: _coverage_shape(4_000))
        large = _min_wall_ms(lambda: _coverage_shape(8_000))
        _assert_linear_per_doubling(small, large, 2, 5.0)

    @pytest.mark.timing
    def test_coverage_matching_cells_avoid_per_cell_pow_overhead(self) -> None:
        """All-matching vs all-mismatching operands at 4,096 tokens execute
        the exact same N*N DP cell count. Recomputing ``f(run) = run^1.2``
        via ``libm::pow`` on every matching cell makes the all-matching
        pass ~6x slower than the all-mismatching pass (183ms vs 31ms on
        4k x 4k, ~2.9s vs ~0.38s at the 16k cap); a precomputed shape
        table keeps matching cells within a small constant factor of
        mismatching cells (gate 4.0x, load-independent ratio)."""
        a = "word " * 4_096
        b = "other " * 4_096
        assert tors.grounding_coverage(a, a) == pytest.approx(1.0, abs=1e-9)
        assert tors.grounding_coverage(a, b) == 0.0

        def measure() -> tuple[float, float]:
            match_ms = _min_wall_ms(lambda: tors.grounding_coverage(a, a), samples=3)
            mismatch_ms = _min_wall_ms(lambda: tors.grounding_coverage(a, b), samples=3)
            return match_ms, mismatch_ms

        def check(walls: tuple[float, float]) -> None:
            match_ms, mismatch_ms = walls
            ratio = match_ms / mismatch_ms
            assert match_ms < 4.0 * mismatch_ms, (
                f"all-match DP ({match_ms:.2f}ms) took {ratio:.2f}x all-mismatch DP "
                f"({mismatch_ms:.2f}ms) over identical 4096x4096 cell counts (allowed < 4.0x): "
                "matching cells are paying per-cell transcendental powf overhead"
            )

        first_clean(measure, check, samples=3, label="the grounding_coverage match/mismatch ratio")


# --- dedup_near_dup: the documented pair-sweep cost class -------------------------
#
# The near-dup dedup holds no index ACROSS calls (docs/design.md's
# small-candidate-set scope: no LSH banding table, every call from
# scratch). The simhash and minhash methods score every pair; the shingle
# method runs an exact in-call prefix filter over sorted shingle vectors,
# linear on a disjoint corpus and degrading to the same O(n^2) wall when
# pairs share prefix shingles. The pin here holds that documented cost
# CLASS: nothing WORSE than quadratic, with an explicit absolute wall
# budget for the documented candidate-set size.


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


class TestDedupNearDupPairSweepScaling:
    @pytest.mark.timing
    def test_pair_sweep_stays_within_the_quadratic_class(self) -> None:
        """1k -> 4k documents (4x, fingerprint-distinct, simhash method):
        measured 14ms -> 74ms, ratio 5.3 (the linear fingerprint pass
        dilutes the quadratic sweep at these sizes; 4x input means 16x
        pair checks at full quadratic), gate 4.5x per doubling -- the
        quadratic bound 4.0 plus measurement margin, far under any
        cubic's 64x."""
        small, large = _min_wall_ms(lambda: tors.dedup_near_dup(_dedup_corpus(1_000))), (
            _min_wall_ms(lambda: tors.dedup_near_dup(_dedup_corpus(4_000)))
        )
        _assert_quadratic_per_doubling(small, large, 4, 4.5)

    @pytest.mark.timing
    def test_documented_candidate_set_has_an_explicit_wall_budget(self) -> None:
        """The budget pin, absolute, not relative: the documented
        small-candidate-set shape (1k documents, the size the API docs
        name as the comfortable ceiling) must complete in well under a
        second for every method. On this disjoint-vocabulary corpus the
        measured walls are ~7ms (simhash), ~10ms (the shingle method's
        exact in-call prefix filter, its linear case), and ~20ms
        (minhash); 2.0s is an order of magnitude over the slowest and
        still an honest 'sub-second-scale call' contract, so a regression
        past it is a defect, not noise."""
        corpus = _dedup_corpus(1_000)
        assert _min_wall_ms(lambda: tors.dedup_near_dup(corpus, method="simhash")) < 2_000.0
        assert _min_wall_ms(lambda: tors.dedup_near_dup(corpus, method="shingle")) < 2_000.0
        assert _min_wall_ms(lambda: tors.dedup_near_dup(corpus, method="minhash")) < 2_000.0

    @pytest.mark.timing
    def test_shingle_disjoint_corpus_stays_linear_via_prefix_filter(self) -> None:
        """500 -> 1,000 -> 2,000 disjoint 40-word docs at threshold=0.9:
        exact in-call prefix filtering over sorted shingle sets avoids
        comparing documents that share no prefix shingle, keeping disjoint
        corpora linear at every doubling (gate 3.0x per doubling) and
        faster than the unindexed MinHash sweep at n=2,000 (gate 3.0x).
        An unindexed O(n^2) pairwise HashSet sweep grows ~4x per doubling
        and runs ~14x slower than MinHash at n=2,000."""
        corpora = [_dedup_corpus(n) for n in (500, 1_000, 2_000)]
        for n, corpus in zip((500, 1_000, 2_000), corpora, strict=True):
            out = tors.dedup_near_dup(corpus, threshold=0.9, method="shingle")
            assert len(out["kept"]) == n
            assert out["dropped"] == []

        def measure() -> tuple[float, float, float, float]:
            w500 = _min_wall_ms(
                lambda: tors.dedup_near_dup(corpora[0], threshold=0.9, method="shingle"),
                samples=2,
            )
            w1000 = _min_wall_ms(
                lambda: tors.dedup_near_dup(corpora[1], threshold=0.9, method="shingle"),
                samples=2,
            )
            w2000 = _min_wall_ms(
                lambda: tors.dedup_near_dup(corpora[2], threshold=0.9, method="shingle"),
                samples=2,
            )
            w2000_minhash = _min_wall_ms(
                lambda: tors.dedup_near_dup(corpora[2], threshold=0.9, method="minhash"),
                samples=2,
            )
            return w500, w1000, w2000, w2000_minhash

        def check(walls: tuple[float, float, float, float]) -> None:
            w500, w1000, w2000, w2000_minhash = walls
            _assert_linear_per_doubling(w500, w1000, 2, LINEAR_GATE_PER_DOUBLING)
            _assert_linear_per_doubling(w1000, w2000, 2, LINEAR_GATE_PER_DOUBLING)
            ratio = w2000 / w2000_minhash
            assert w2000 < 3.0 * w2000_minhash, (
                f"shingle dedup at n=2000 ({w2000:.2f}ms) took {ratio:.2f}x minhash "
                f"({w2000_minhash:.2f}ms, allowed < 3.0x): shingle sweep is still "
                "scanning O(n^2) pairs without exact prefix filtering"
            )

        first_clean(measure, check, samples=3, label="the shingle disjoint-corpus scaling pin")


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
        small, large = (
            _min_wall_ms(lambda: tors.scrub_secrets(_secrets_log_corpus(25_000))),
            _min_wall_ms(lambda: tors.scrub_secrets(_secrets_log_corpus(100_000))),
        )
        _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)

    @pytest.mark.timing
    def test_dense_class_run_flood_stays_linear(self) -> None:
        """The adversarial shape: 100k -> 400k repeated "AKIA" heads in
        one long [0-9A-Z] run (every head a failed exact-width
        candidate). The failed-walk disjointness invariant keeps it
        linear -- measured 0.71ms -> 2.88ms, ratio 4.08 (~2.04x per
        doubling), gate 3.0x per doubling; a rescan is ~4x per doubling
        and trips it."""
        small, large = (
            _min_wall_ms(lambda: tors.scrub_secrets(_aws_head_flood(100_000))),
            _min_wall_ms(lambda: tors.scrub_secrets(_aws_head_flood(400_000))),
        )
        _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)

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
        small = _min_wall_ms(lambda: tors.lsh_candidates(small_sigs, bands=16, rows=4))
        large = _min_wall_ms(lambda: tors.lsh_candidates(large_sigs, bands=16, rows=4))
        _assert_linear_per_doubling(small, large, 2, LINEAR_GATE_PER_DOUBLING)

    @pytest.mark.timing
    def test_stays_linear_in_the_band_count(self) -> None:
        """Fixed 10k signatures at num_perm=64, bands 8 -> 16 (rows 8 ->
        4, so every row is hashed exactly once either way and the bucket
        tables double): measured ~2.1x, gate 3.0x per doubling."""
        sigs = _lsh_signatures(10_000, num_perm=64)
        small = _min_wall_ms(lambda: tors.lsh_candidates(sigs, bands=8, rows=8))
        large = _min_wall_ms(lambda: tors.lsh_candidates(sigs, bands=16, rows=4))
        _assert_linear_per_doubling(small, large, 2, LINEAR_GATE_PER_DOUBLING)

    @pytest.mark.timing
    def test_documented_corpus_shape_has_an_explicit_wall_budget(self) -> None:
        """The budget pin, absolute, not relative: the documented
        corpus-scale shape (20k signatures x 128 rows, bands=32/rows=4)
        must complete in well under a second -- measured ~40ms of
        hashing plus extraction. 1.0s is ~25x the measured band and
        still pins the 'one fast pass' contract; a regression past it is
        a defect, not noise."""
        sigs = _lsh_signatures(20_000, num_perm=128)
        assert _min_wall_ms(lambda: tors.lsh_candidates(sigs, bands=32, rows=4)) < 1_000.0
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
        small = _min_wall_ms(
            lambda: tors.minhash_signature(small_text, num_perm=128, method="superminhash")
        )
        large = _min_wall_ms(
            lambda: tors.minhash_signature(large_text, num_perm=128, method="superminhash")
        )
        _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)

    @pytest.mark.timing
    def test_weighted_icws_stays_linear_in_tokens(self) -> None:
        """Distinct-rich 20k -> 80k tokens (4x) at num_perm=128: the count
        walk is O(tokens) and the ICWS sweep O(distinct * num_perm),
        measured ~3.9x, gate 3.0x per doubling."""
        small_text, large_text = _distinct_rich_text(20_000), _distinct_rich_text(80_000)
        small = _min_wall_ms(lambda: tors.weighted_minhash_signature(small_text, num_perm=128))
        large = _min_wall_ms(lambda: tors.weighted_minhash_signature(large_text, num_perm=128))
        _assert_linear_per_doubling(small, large, 4, LINEAR_GATE_PER_DOUBLING)


# --- chunk_quality: the sentence/chunk boundary sweep -------------------------------
#
# The quality pass over the chunk family's own output: integrity counts
# per-sentence boundary crossings over a SORTED boundary set (a binary
# search pair per sentence), cohesion finds each chunk's contained
# sentences by a binary-search pair into the sorted segmentation --
# O((S + C) log(S + C)). The first cut scanned every chunk per sentence
# and every sentence per chunk (O(S * C)): measured 802ms -> 6530ms for
# a 3x input at document scale (8.1x; the finding's box measured the
# same shape 355ms -> 2956ms, 8.3x).


def _chunk_quality_shape(n_sentences: int) -> dict:
    text = "The oil sample read fine. " * n_sentences
    return tors.chunk_quality(tors.chunk_text(text, 50), text)


class TestChunkQualityScanScaling:
    @pytest.mark.timing
    def test_the_sentence_chunk_sweep_stays_linear(self) -> None:
        """~19k -> ~58k chunks over ~0.9 -> ~2.7 MB (3x input), the
        family's own output at the finding's document scale: the sweep
        is one boundary sort plus a binary-search pair per sentence and
        per chunk, so a 3x input measures ~3x (the old O(S*C) scans
        measured 8.1x here, 355ms -> 2956ms on the finding's box). The
        gate is this axis's own 3.5x-per-3x band -- a linear sweep sits
        ~10% under it on a quiet box while a quadratic's 8x+ blows
        through; the ratio is load-independent, so the cell passes on
        the first clean window over up to 3 (first_clean)."""
        small, large = _min_wall_ms(lambda: _chunk_quality_shape(35_000)), _min_wall_ms(
            lambda: _chunk_quality_shape(105_000)
        )
        assert large < 3.5 * small, (
            f"cost grew {small:.2f}ms -> {large:.2f}ms for a 3x input "
            f"({large / small:.2f}x, allowed 3.5x): the sentence/chunk "
            "scans grew superlinear"
        )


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

_MIB = 1024 * 1024


def _sized(unit: str, size_bytes: int) -> str:
    return unit * max(1, size_bytes // len(unit))


def _assert_linear_sweep(
    build,
    call,
    *,
    sizes: tuple[float, ...] = (1, 2, 4, 8),
    gate: float = LINEAR_GATE_PER_DOUBLING,
) -> list[float]:
    """Assert ``call`` stays linear across a four-point size sweep.

    Every input is built ONCE, OUTSIDE the timer: a corpus build is a Python
    `str` allocation, so timing it would add a per-byte constant to both sides
    of every ratio and dilute the growth signal the cell exists to carry (the
    file's own convention, e.g. `_lsh_signatures`). The measured walls (ms) are
    returned so a cell can record them."""
    texts = [build(int(mib * _MIB)) for mib in sizes]
    measured: list[float] = []

    def measure() -> list[float]:
        return [_min_wall_ms(lambda text=text: call(text)) for text in texts]

    def check(walls: list[float]) -> None:
        for small, large in itertools.pairwise(walls):
            _assert_linear_per_doubling(small, large, 2, gate)
        measured[:] = walls

    first_clean(measure, check, samples=3, label="the linear size sweep")
    return measured


class TestCompiledRedactorScaling:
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
            started = monotonic()
            with pytest.raises(ValueError, match="max_chars"):
                tors.fold_with_offsets(text, max_chars=1024)
            wall_ms = (monotonic() - started) * 1e3
            assert wall_ms < 100.0, (
                f"the {mib} MiB NFKC bomb took {wall_ms:.1f}ms to abort at "
                "max_chars=1024: the cap is not being enforced inside the "
                "expansion loop"
            )

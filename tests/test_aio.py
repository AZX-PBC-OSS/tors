"""The gate for ``tors.aio``: the awaitable spellings of tors's curated
large-input functions (see ``tors/aio.py``'s module docstring for the
exact list and why the rest of ``tors`` intentionally has no async
twin).

What this gate pins:

- coverage: the facade exports exactly ``tors.aio._WRAPPED``, no more, no
  less. A function added to the curated set fails this gate until the
  facade and the generated stub pick it up.
- signature parity: each async wrapper accepts exactly what its sync
  spelling accepts, parameter names in order, kinds, and defaults
  (``inspect`` against the live function, the ``test_pyi_drift.py``
  method applied across the facade).
- stub freshness: ``aio.pyi`` is the exact output of
  ``tools/gen_aio_stub.py`` over the current ``__init__.pyi`` (a stale
  stub fails loudly; regenerate with the tool as part of the change).
- no hidden branch: every wrapper is a coroutine function that
  unconditionally awaits ``asyncio.to_thread``: there is no code path
  where a wrapper runs its work inline on the caller's own turn, which
  would make it lie about being async.
- await correctness: results equal the sync spellings, keyword-only
  parameters pass through, and the event loop stays responsive during a
  whole-corpus call: a heartbeat coroutine keeps ticking with worst gaps
  well under the call's own wall while a large ``diff_opcodes`` await
  runs in the worker thread. That is the facade's whole reason to exist,
  asserted directly: the exact property whose absence (an async wrapper
  that silently blocks the loop) is a real, previously-shipped bug in at
  least one other GIL-releasing native-extension library's own async
  wrapper.
"""

from __future__ import annotations

import asyncio
import binascii
import inspect
import time
from pathlib import Path

import pytest

import tors
import tors.aio
from reference import prose

_PYI = Path(__file__).resolve().parent.parent / "python" / "tors" / "aio.pyi"


class TestCoverage:
    def test_the_facade_covers_exactly_the_curated_wrapped_set(self) -> None:
        expected = set(tors.aio._WRAPPED)  # noqa: SLF001
        assert set(tors.aio.__all__) == expected
        assert set(vars(tors.aio)) >= expected
        # Nothing outside the curated set gets an async twin, including the
        # iterator constructors and every small/cheap function.
        for name in tors.__all__:
            if name not in expected:
                assert not hasattr(tors.aio, name), name

    def test_every_wrapper_is_a_coroutine_function(self) -> None:
        for name in tors.aio.__all__:
            assert inspect.iscoroutinefunction(getattr(tors.aio, name)), name

    def test_the_input_scaling_fuzzy_and_repair_family_has_twins(self) -> None:
        """The heavy tail the facade exists for must not be left on the
        sync spelling alone: the fuzzy metrics and the JSON-repair family
        are quadratic/linear native passes whose documented measurements
        reach seconds and minutes on large inputs (``levenshtein`` alone
        is the n² shape), and ``truncate_to_bounds``/``truncate_to_bytes``
        are the same input-scaling single native passes their
        ``truncate_ellipsis`` sibling already is. Each must be an awaitable
        twin here, not a documented exclusion."""
        heavy = (
            "decode_auto",
            "fuzzy_align_tokens",
            "get_close_matches",
            "is_grounded",
            "jaro",
            "jaro_winkler",
            "levenshtein",
            "repair_json",
            "repair_json_diagnostics",
            "repair_json_loads",
            "sentence_count",
            "simhash128",
            "simhash64",
            "similarity_ratio",
            "truncate_suffix_to_bounds",
            "truncate_to_bounds",
            "truncate_to_bytes",
            "word_count",
            "grapheme_bounds",
            "grapheme_count",
        )
        missing = [name for name in heavy if name not in tors.aio.__all__]
        assert not missing, f"no async twin for a documented-minutes-scale function: {missing}"


class TestSignatureParity:
    def test_each_wrapper_accepts_exactly_what_the_sync_spelling_accepts(self) -> None:
        drift = []
        for name in tors.aio.__all__:
            async_params = [
                (p.name, p.kind, p.default)
                for p in inspect.signature(getattr(tors.aio, name)).parameters.values()
                if p.name not in ("args", "kwargs")
            ]
            sync_params = [
                (p.name, p.kind, p.default)
                for p in inspect.signature(getattr(tors, name)).parameters.values()
            ]
            if async_params != sync_params:
                drift.append((name, sync_params, async_params))
        assert not drift, f"signature drift: {drift[:3]}"


class TestStubFreshness:
    def test_the_committed_stub_is_the_generator_output(self) -> None:
        import ast

        import gen_aio_stub  # type: ignore[import-not-found]  # tools/ on sys.path below

        source = (
            Path(__file__).resolve().parent.parent / "python" / "tors" / "__init__.pyi"
        ).read_text(encoding="utf-8")
        expected, count = gen_aio_stub._translate(source, frozenset(tors.aio._WRAPPED))  # noqa: SLF001
        assert count == len(tors.aio._WRAPPED), (
            "an overload set is one wrapped function, not one function per @overload def"
        )
        assert _PYI.read_text(encoding="utf-8") == expected, (
            "python/tors/aio.pyi is stale: run "
            "`uv run --no-sync python tools/gen_aio_stub.py` and commit it with "
            "the __init__.pyi change"
        )
        # And the stub covers exactly the facade.
        stubbed = {
            node.name
            for node in ast.parse(_PYI.read_text(encoding="utf-8")).body
            if isinstance(node, ast.AsyncFunctionDef)
        }
        assert stubbed == set(tors.aio.__all__)

    def test_no_stub_signature_uses_the_wrong_awaitable_wrapper(self) -> None:
        """An ``async def`` function's return annotation is what awaiting
        it resolves to, never ``Awaitable[T]``: that describes the
        coroutine object itself. A regression here would silently mistype
        every caller of the facade. Checked against the actual parsed
        signatures, not a substring scan of the file (the module
        docstring legitimately discusses the term in prose)."""
        import ast

        tree = ast.parse(_PYI.read_text(encoding="utf-8"))
        for node in tree.body:
            if not isinstance(node, ast.AsyncFunctionDef) or node.returns is None:
                continue
            returns_source = ast.unparse(node.returns)
            assert "Awaitable" not in returns_source, (
                f"{node.name}'s return annotation is {returns_source!r}"
            )


class TestAwaitCorrectness:
    @pytest.mark.parametrize(
        ("name", "args", "kwargs"),
        [
            ("diff_opcodes", ("qabxcd", "abYcd"), {}),
            ("diff_opcodes_lines", ("a\nb\nc\n", "a\nB\nc\n"), {}),
            ("chunk_text", ("cats are cute and cats are fun", 12), {}),
            ("chunk_by_words", ("one two three four five six", 2), {}),
            ("chunk_by_sentences", ("One. Two. Three.", 1), {}),
            ("chunk_by_paragraphs", ("a\n\nb\n\nc", 1), {}),
            ("chunk_by_lines", ("l1\nl2\nl3\nl4\nl5", 2), {}),
            ("chunk_cdc", (b"x" * 20_000,), {}),
            ("chunk_hierarchical", ("One. Two. Three. Four.", 8), {}),
            ("chunk_markdown", ("# Title\n\nbody text", 12), {}),
            ("chunk_markdown", ("# Title\n\nalpha beta gamma", 12), {"overlap": 4}),
            # the two 2026 chunk-evaluation/report surfaces, same sweep
            ("chunk_quality", ([(0, 8), (8, 17)], "cats are cute and cats are fun"), {}),
            (
                "grounding_report",
                (
                    "The pump failed. The bushing torque spec was 42 Nm.",
                    ["log: the bushing torque spec was 42 Nm"],
                ),
                {"query": "torque"},
            ),
            # the token-budget twins' keyword-only max_tokens/overlap
            # marshalling through to_thread's kwargs path (the aio
            # twins are in this sweep like every other chunker)
            (
                "chunk_to_budget",
                ("One. Two. Three. Four.", lambda s: len(s.split())),
                {"max_tokens": 2},
            ),
            (
                "chunk_to_offsets",
                ("One. Two. Three. Four.", [(0, 4), (5, 9), (10, 16), (17, 22)]),
                {"max_tokens": 3, "overlap": 1},
            ),
            ("word_count", ("one two three four",), {}),
            ("word_count", ("one two three four",), {"filter": "non_whitespace"}),
            ("word_bounds", ("one two",), {"filter": "non_whitespace"}),
            ("word_bounds", ("one two",), {"filter": "alphanumeric"}),
            ("sentence_count", ("One. Two. Three.",), {}),
            ("grapheme_count", ("cafe\u0301 \U0001f468\u200d\U0001f469\u200d\U0001f467",), {}),
            (
                "grapheme_bounds",
                ("cafe\u0301 \U0001f468\u200d\U0001f469\u200d\U0001f467",),
                {},
            ),
            ("simhash64", ("the quick brown fox jumps over the lazy dog",), {}),
            ("simhash128", ("the quick brown fox jumps over the lazy dog",), {}),
            (
                "minhash_signature",
                ("the quick brown fox jumps over the lazy dog",),
                {"num_perm": 8},
            ),
            # a None-entry separator list must marshal through to_thread's
            # kwargs path exactly like the sync spelling's own list[str|None]
            ("chunk_hierarchical", ("One. Two. Three Four Five.", 5), {"separators": ["\n", None]}),
            ("tf_idf", (["the cat sat", "the dog ran"],), {}),
            ("bm25_rank", ("cat", ["the cat sat", "the dog ran"]), {}),
            ("mrr", (["x", "x", "a"], {"a"}), {"duplicates": "preserve_positions"}),
            ("recall_at_k", (["x", "x", "a"], {"a"}, 2), {"duplicates": "preserve_positions"}),
            (
                "precision_at_k",
                (["a", "a", "b"], {"a", "b"}, 2),
                {"duplicates": "preserve_positions"},
            ),
            (
                "ndcg_at_k",
                (["a", "a", "b"], {"a", "b"}),
                {"k": 3, "gains": {"a": 2, "b": 1}, "duplicates": "preserve_positions"},
            ),
            ("apply_pipeline", (["Café", "MUSEUM"],), {"lowercase": True}),
            ("normalize", ("line one  \n\n\nline two\r\n",), {}),
            ("finalize", ("line one  \n\n\nline two\r\n",), {}),
            ("decode_utf8", ("Café".encode(),), {}),
            ("decode_auto", (b"Caf\xc3\xa9",), {}),
            ("decode_auto", (b"\xff\xfeh\x00i\x00",), {"return_encoding": True}),
            ("decode_auto", (b"hello \x81",), {"errors": "replace"}),
            ("finalize_utf8", (b"line one  \n\n",), {}),
            ("decode_utf16", ("hi".encode("utf-16"),), {}),
            ("b64_encode_bytes", (b"hello world",), {}),
            ("b64_encode_bytes", (b"\xfb\xff\xbf",), {"urlsafe": True, "padding": False}),
            ("b64_decode", ("aGVsbG8gd29ybGQ=",), {}),
            ("b64_decode", ("-_-_",), {"urlsafe": True, "padding": False}),
            ("b64_decode", ("Zg==",), {"strict_padding_bits": True}),
            ("truncate_ellipsis", ("hello world", 6), {}),
            ("truncate_suffix_to_bounds", ("cats are cute", 9), {}),
            ("truncate_suffix_to_bounds", ("One. Two. Three.", 12), {"boundary": "sentence"}),
            ("truncate_suffix_to_bounds", ("cats are cute", 6), {"boundary": "grapheme"}),
            ("truncate_to_bounds", ("cats are cute", 9), {}),
            ("truncate_to_bytes", ("cats are cute", 12), {"boundary": "word"}),
            ("truncate_to_bytes", ("cats are cute", 12), {"boundary": "word", "ellipsis": "…"}),
            ("truncate_to_bytes", ("中文测试", 5), {}),
            ("levenshtein", ("kitten", "sitting"), {}),
            ("jaro", ("dixon", "dicksonx"), {}),
            ("jaro_winkler", ("martha", "marhta"), {}),
            ("similarity_ratio", ("kitten", "sitting"), {}),
            ("get_close_matches", ("appel", ["ape", "apple", "peach"]), {}),
            (
                "fuzzy_align_tokens",
                (["colour", "fox"], ["the", "quick", "color", "fox"]),
                {"include_ops": True},
            ),
            (
                "fuzzy_align_tokens",
                (["2024"], ["2025"]),
                {"token_threshold": 0.75, "min_score": 0.0},
            ),
            (
                "is_grounded",
                ("the fox jumps", "the quick brown fox jumps over the lazy dog"),
                {"fuzzy": True, "threshold": 0.6},
            ),
            ("repair_json", ('{"a": 1,}',), {}),
            ("repair_json_loads", ('{"a": 1,}',), {}),
            ("repair_json_diagnostics", ('{"a": 1,}',), {}),
            ("strip_controls", ("a\x00b\x7fc",), {}),
            ("strip_controls", ("a\u00a0b\u2028c",), {"mode": "nonprintable"}),
            ("strip_controls", ("a\ud800b",), {"mode": "nonprintable"}),
            ("strip_controls", ("render\x1b[31mred\x00\x00text",), {"strip_ansi": True}),
            ("strip_controls", ("a\x00b",), {"replacement": ""}),
            ("strip_controls", ("a\u00a0b",), {"mode": "nonprintable", "replacement": ""}),
            ("strip_unstorable", ("a\x00b\ud800c\td",), {}),
            ("strip_unstorable", ("plain ascii \u4e16\u754c",), {}),
            (
                "strip_accents",
                (
                    "cafe\u0301 "
                    + chr(0xD55C)
                    + chr(0xAE00)
                    + " \u0915\u093f 1\ufe0f\u20e3",
                ),
                {},
            ),
            ("strip_accents", ("plain ascii",), {}),
            (
                "strip_html_tags",
                ("<p>Tom &amp; <b>Jerry</b></p>  <script>x</script>",),
                {},
            ),
            (
                "strip_html_tags",
                ("<div>a</div>   <div>b</div>",),
                {"collapse_whitespace": True, "unescape": False},
            ),
            (
                "strip_html_tags",
                ("<p>Hello</p><p>World</p>",),
                {"tag_separator": "\n"},
            ),
            ("strip_invisible", ("a\u200bb\u00adc",), {}),
            ("strip_invisible", ("\u00bca\u2060b",), {"mode": "minimal"}),
            ("strip_invisible", ("a\ud800b",), {"mode": "renderless"}),
            ("scrub_pii", ("a@b.co +1 415 555 2671",), {}),
            (
                "scrub_pii_report",
                ("leaked Bearer eyJhbGciOiJIUzI1NiJ9.c2ln.c2ln",),
                {"families": ["jwt"]},
            ),
            (
                "scrub_log_text",
                ("job failed\nDETAIL:  Key (k)=('v') s. dsn=pg://u:pw@h/db?password=x",),
                {},
            ),
            ("scrub_log_text", ("Bearer status-secret",), {"rules": "all"}),
            ("scrub_log_text", ("Bearer status-secret", "default"), {}),
            # the object canonicalization pair, both canonical forms
            ("canonical_json_jcs", ({"b": 1, "a": [True, None]},), {}),
            ("canonical_json_jcs", ({"p\u00e9ch\u00e9": 1e21},), {}),
            ("content_hash", ({"b": 1, "a": [True, None]},), {}),
            ("content_hash", ({"b": 1, "a": [True, None]},), {"spec": "jcs"}),
        ],
        ids=lambda value: value if isinstance(value, str) else "",
    )
    def test_awaiting_equals_the_sync_spelling(self, name: str, args: tuple, kwargs: dict) -> None:
        async def run() -> object:
            return await getattr(tors.aio, name)(*args, **kwargs)

        expected = getattr(tors, name)(*args, **kwargs)
        assert asyncio.run(run()) == expected

    def test_awaiting_strip_accents_propagates_strict_utf8_errors(self) -> None:
        async def run() -> None:
            with pytest.raises(UnicodeEncodeError, match="surrogates not allowed"):
                await tors.aio.strip_accents("a\ud800b")

        asyncio.run(run())

    def test_awaiting_decode_auto_propagates_the_strict_unicode_decode_error(self) -> None:
        async def run() -> None:
            with pytest.raises(UnicodeDecodeError, match="truncated data"):
                await tors.aio.decode_auto(b"\xff\xfe\x00\x00A\x00\x00\x00B")

        asyncio.run(run())

    def test_awaiting_b64_decode_propagates_the_strict_padding_bits_error(self) -> None:
        async def run() -> None:
            with pytest.raises(binascii.Error, match="Incorrect padding"):
                await tors.aio.b64_decode("Zh==", strict_padding_bits=True)

        asyncio.run(run())

    def test_awaiting_the_word_filter_refusal_matches_the_sync_spelling(self) -> None:
        """The `filter=` closed set travels through the thread hop unchanged:
        an unknown name raises the same `ValueError` the sync spelling raises,
        from the same native parser."""

        async def run() -> None:
            for name in ("word_bounds", "word_count"):
                with pytest.raises(ValueError, match="must be one of") as awaited:
                    await getattr(tors.aio, name)("one two", filter="__invalid__")
                with pytest.raises(ValueError) as direct:
                    getattr(tors, name)("one two", filter="__invalid__")
                assert str(awaited.value) == str(direct.value)

        asyncio.run(run())

    def test_awaiting_content_hash_propagates_the_spec_refusal(self) -> None:
        """The `spec=` closed set travels through the thread hop unchanged: an
        unknown name raises the same `ValueError` the sync spelling raises,
        from the same native parser."""

        async def run() -> None:
            with pytest.raises(ValueError, match="must be one of") as awaited:
                await tors.aio.content_hash({"a": 1}, spec="canonical")
            with pytest.raises(ValueError) as direct:
                tors.content_hash({"a": 1}, spec="canonical")
            assert str(awaited.value) == str(direct.value)

        asyncio.run(run())

    def test_awaiting_the_jcs_surfaces_propagates_their_refusals(self) -> None:
        """Both RFC 8785 spellings refuse the same shapes through the hop:
        unsafe integers and non-finite floats (`ValueError`), non-`str` keys
        (`TypeError`), and lone surrogates (`UnicodeEncodeError`)."""

        async def run() -> None:
            with pytest.raises(ValueError, match="I-JSON safe range"):
                await tors.aio.canonical_json_jcs({"n": 2**53})
            with pytest.raises(ValueError, match="must be finite"):
                await tors.aio.content_hash([float("nan")], spec="jcs")
            with pytest.raises(TypeError, match="keys must be str"):
                await tors.aio.canonical_json_jcs({1: 1})
            with pytest.raises(UnicodeEncodeError, match="surrogates not allowed"):
                await tors.aio.content_hash("a\ud800b", spec="jcs")

        asyncio.run(run())

    def test_awaiting_content_hash_propagates_the_python_walk_refusal(self) -> None:
        """The default (`spec="python"`) canonical form's own refusals travel
        the hop too: an unsupported leaf reaches the caller as the walk's
        `TypeError`, not as a wrapped coroutine failure."""

        async def run() -> None:
            with pytest.raises(TypeError, match="values must be"):
                await tors.aio.content_hash({"a": b"bytes"})

        asyncio.run(run())

    def test_keyword_only_parameters_pass_through(self) -> None:
        async def run() -> object:
            return await tors.aio.diff_opcodes(
                "abcabcabcXdefdefdef",
                "abcabcabcYdefdefdef",
                deadline_ms=60_000.0,
            )

        assert asyncio.run(run()) == tors.diff_opcodes(
            "abcabcabcXdefdefdef", "abcabcabcYdefdefdef", deadline_ms=60_000.0
        )

    def test_awaiting_truncate_suffix_to_bounds_preserves_identity_when_within_budget(self) -> None:
        s = "cats are cute"

        async def run() -> None:
            assert await tors.aio.truncate_suffix_to_bounds(s, len(s)) is s
            assert await tors.aio.truncate_suffix_to_bounds(s, len(s), boundary="sentence") is s
            assert await tors.aio.truncate_suffix_to_bounds(s, len(s), boundary="grapheme") is s

        asyncio.run(run())

    def test_awaiting_truncate_to_bytes_preserves_identity_when_within_budget(self) -> None:
        s = "cats are cute"

        async def run() -> None:
            assert await tors.aio.truncate_to_bytes(s, len(s), ellipsis="…") is s
            assert await tors.aio.truncate_to_bytes(s, len(s), boundary="word") is s

        asyncio.run(run())

    def test_awaiting_the_scrub_masks_a_comma_ows_api_key_list(self) -> None:
        async def run() -> str:
            return await tors.aio.scrub_log_text(
                "x-api-key: k1, k2 request_id=abc", ["api_key_headers"]
            )

        assert asyncio.run(run()) == "x-api-key: *** request_id=abc"

    def test_awaiting_the_scrub_returns_the_one_call_fixed_point(self) -> None:
        """The async facade inherits the scrub's bounded fixed point as-is:
        the awaited call returns the fully redacted convergence corner (the
        input whose quoted conninfo tail masks its glued suffix and then arms
        the userinfo rule over two value-changing rounds) on the FIRST await,
        and a second await is value-equal. No caller-side iteration, and the
        wrapper adds no round of its own."""
        corner = "x://u:p&pwd='a'/b&x@h"

        async def run() -> tuple[str, str]:
            first = await tors.aio.scrub_log_text(corner)
            return first, await tors.aio.scrub_log_text(first)

        first, second = asyncio.run(run())
        assert first == "x://u:***@h"
        assert second == first

    @pytest.mark.timing
    def test_the_event_loop_stays_responsive_during_a_whole_corpus_call(self) -> None:
        """The facade's reason to exist, asserted directly: while a large
        ``diff_opcodes`` call runs in the worker thread (a call whose sync
        spelling takes tens of milliseconds or more), the loop stays
        schedulable at heartbeat granularity. A wrapper that silently ran
        the native pass inline (the "lying" failure mode this facade's
        design deliberately avoids) would starve the heartbeat for the
        whole wall instead."""
        from test_gil_release import _assert_loop_stays_responsive

        # 16 MiB, not 2 MiB: the 2 MiB corpus measured ~4.6ms wall on a
        # loaded CI runner, right at the razor's edge of the "must cost
        # something" floor below and prone to landing under it on a
        # faster or differently-loaded box: exactly what happened here.
        # 16 MiB gives real margin toward the docstring's own "tens of
        # milliseconds or more" claim rather than a threshold this test
        # can trip on jitter alone.
        a = prose(16 * 1024 * 1024)
        b = a[: len(a) // 2] + "X" + a[len(a) // 2 :]
        walls: list[float] = []

        async def corpus_call() -> None:
            started = time.perf_counter()
            opcodes = await tors.aio.diff_opcodes(a, b)
            walls.append(time.perf_counter() - started)
            assert len(opcodes) >= 1

        # The shared verdict machinery (same as the dedup async twins):
        # pass-on-first-clean over the heartbeat budgets with the tiered
        # excuses — one starved sample retries (a heartbeat on a shared runner
        # absorbs a scheduler hit on exactly one sample, and the machinery's
        # runqueue-wait account tells that story), while a wrapper that runs
        # the native pass inline dirties every sample and still fails through
        # the tiered verdict.
        asyncio.run(_assert_loop_stays_responsive(corpus_call))

        # The cost floor survives the port: the corpus must actually cost
        # something, on the sample the machinery's verdict cleared.
        wall = walls[-1]
        assert wall > 0.010, "the corpus must actually cost something"


class TestFoldTwins:
    """The evasion-folding pair's twins. ``FoldedText`` exposes read-only
    views and no equality contract, so the pair is compared on the
    observable fields rather than on object identity — and the identity
    lane is asserted the other way round, on the shared object itself."""

    def test_awaiting_the_fold_matches_the_sync_spelling(self) -> None:
        # Fullwidth A, a zero-width space, an ideographic full stop, and a
        # ligature that expands 18x under NFKC: drop, rewrite, expand, and
        # offset-map all in one await.
        text = "\uff21\u200bB\u3002 \ufdfa"

        async def run() -> object:
            return await tors.aio.fold_with_offsets(text)

        expected = tors.fold_with_offsets(text)
        folded = asyncio.run(run())
        assert folded.original == text
        assert folded.text == expected.text
        assert folded.origins == expected.origins
        assert folded.origins is not None

    def test_the_identity_lane_shares_the_original_object(self) -> None:
        text = "plain ascii, nothing renderless here"

        async def run() -> object:
            return await tors.aio.fold_with_offsets(text, mode="renderless")

        folded = asyncio.run(run())
        assert folded.text is text
        assert folded.origins is None

    def test_the_nfkc_default_ignorable_mode_crosses_the_async_twin(self) -> None:
        text = "4111\u20631111\n\uff21\u3002"

        async def run() -> object:
            return await tors.aio.fold_with_offsets(text, mode="nfkc_default_ignorable")

        folded = asyncio.run(run())
        assert folded.text == "41111111\nA."
        assert folded.origins == [0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11]

    def test_the_nfkc_renderless_mode_crosses_the_async_twin(self) -> None:
        text = "adm\u0130n\u3164\u200b。"

        async def run() -> object:
            return await tors.aio.fold_with_offsets(text, mode="nfkc_renderless")

        folded = asyncio.run(run())
        assert folded.text == "admin."
        assert folded.origins == [0, 1, 2, 3, 4, 7]

    def test_the_surrogate_lane_crosses_the_async_twin(self) -> None:
        # An adjacent high+low pair is two Python characters; the twin keeps
        # both indices even though the async hop is a plain thread hop.
        text = "a\ud800\udc00b"

        async def run() -> object:
            return await tors.aio.fold_with_offsets(text, mode="renderless")

        folded = asyncio.run(run())
        assert folded.text == "ab"
        assert folded.origins == [0, 3]
        assert folded.original == text

    def test_every_option_crosses_the_async_twin(self) -> None:
        text = "\u201cStra\u00dfe\u201d\u200b  \u0661"

        async def run() -> object:
            return await tors.aio.fold_with_offsets(
                text,
                mode="compact_alnum",
                casefold=True,
            )

        folded = asyncio.run(run())
        assert folded.text == "strasse\u0661"
        assert folded.origins is not None

    def test_the_async_twin_tags_refusals_with_the_same_kinds(self) -> None:
        async def refused(**kwargs: object) -> object:
            return await tors.aio.fold_with_offsets("a", **kwargs)  # type: ignore[arg-type]

        for kwargs, kind in (
            ({"mode": "nope"}, "refused"),
            ({"mode": "compact_alnum", "fold_typographic": True}, "refused"),
            ({"max_chars": -1}, "refused"),
            ({"mode": "nfkc_invisible", "max_chars": 0}, "char_limit_exceeded"),
        ):
            with pytest.raises(ValueError) as exc_info:
                asyncio.run(refused(**kwargs))
            assert getattr(exc_info.value, "kind", None) == kind, kwargs

    def test_origin_ends_crosses_the_async_twin(self) -> None:
        async def run() -> object:
            return await tors.aio.fold_with_offsets(
                "a  b", mode="minimal", collapse_whitespace=True
            )

        folded = asyncio.run(run())
        assert folded.text == "a b"
        assert folded.origin_ends == [1, 3, 4]


class TestSurrogateTwins:
    def test_surrogate_bearing_text_crosses_every_surrogate_safe_twin(self) -> None:
        text = "a\ud800b"

        async def run() -> tuple[str, str, str, object]:
            return (
                await tors.aio.strip_invisible(text, mode="renderless"),
                await tors.aio.strip_unstorable(text),
                await tors.aio.strip_controls(text, mode="nonprintable"),
                await tors.aio.fold_with_offsets(text, mode="renderless"),
            )

        stripped, unstored, scrubbed, folded = asyncio.run(run())
        assert stripped == "ab"
        assert unstored == "ab"
        assert scrubbed == "a b"
        assert folded.text == "ab"
        assert folded.origins == [0, 2]

    def test_the_scrub_twins_neutralize_lone_surrogates_the_same_way(self) -> None:
        # The scrub family's async twins are its sync spellings in a worker
        # thread, so they inherit the boundary's 1:1 neutralization: no raise,
        # one U+FFFD per surrogate, valid UTF-8, and report text equal to the
        # scrub it accounts for.
        text = "a\ud800\udc00b"

        async def run() -> tuple[object, ...]:
            pii_report = await tors.aio.scrub_pii_report(text, [])
            secret_report = await tors.aio.scrub_secrets_report(text, [])
            return (
                await tors.aio.scrub_log_text(text, []),
                await tors.aio.scrub_pii(text, []),
                pii_report["text"],
                await tors.aio.scrub_secrets(text, []),
                secret_report["text"],
            )

        assert asyncio.run(run()) == ("a\ufffd\ufffdb",) * 5

    def test_the_async_pii_report_keeps_exact_argument_spans(self) -> None:
        text = "a\ud800\udc00b@example.com"

        async def run() -> dict[str, object]:
            return await tors.aio.scrub_pii_report(text, ["contact_email"], salt="")

        report = asyncio.run(run())
        (span,) = report["spans"]
        assert text[span["start"] : span["end"]] == "b@example.com"
        assert report["text"] == tors.scrub_pii(text, ["contact_email"], salt="")


class TestSanitizeThenScrubTwins:
    """The async facade composes the same display-sanitize-then-redact
    pipeline as the synchronous surface: ``strip_controls(mode="nonprintable")``
    runs under the loop's worker thread, and the scrubbers it feeds are the
    same awaited functions consumers already call."""

    def test_the_sanitize_then_scrub_pipeline_crosses_every_twin(self) -> None:
        text = (
            "key:\x85\u202e\u00a0\u3000\ud800AKIAIOSFODNN7EXAMPLE\udc00"
            " reach\x85me@example.com"
        )
        sync_display = tors.strip_controls(text, mode="nonprintable")

        async def run() -> tuple[str, str, str, str]:
            display = await tors.aio.strip_controls(text, mode="nonprintable")
            return (
                display,
                await tors.aio.scrub_log_text(display),
                await tors.aio.scrub_secrets(display),
                await tors.aio.scrub_pii(display, ["contact_email"], salt=""),
            )

        display, log, secrets, pii = asyncio.run(run())
        assert display == sync_display == "key: AKIAIOSFODNN7EXAMPLE  reach me@example.com"
        assert all(ch.isprintable() for ch in display)
        # Valid UTF-8 out of a surrogate-bearing argument, through the thread hop.
        assert display.encode("utf-8").decode("utf-8") == display
        assert log == tors.scrub_log_text(sync_display)
        assert secrets == tors.scrub_secrets(sync_display)
        assert pii == tors.scrub_pii(sync_display, ["contact_email"], salt="")
        assert "AKIAIOSFODNN7EXAMPLE" not in log
        assert "me@example.com" not in pii


class TestSanitizerCompositionTwins:
    """The three-sanitizer store pipeline crosses the async facade: display
    sanitize (``strip_controls``), accent fold (``strip_accents``), storage
    deletion (``strip_unstorable``), each awaited in turn on one payload
    carrying every dirty class at once. The twins must land exactly where
    the synchronous pipeline does, valid UTF-8 end to end across the
    worker-thread hops."""

    # NUL, lone surrogates, a literal U+FFFD, OSC/8-bit C1/SGR ANSI
    # sequences, C0 and non-printable controls, NFD ``cafe``, Hangul, and
    # an unterminated CSI tail.
    PAYLOAD = (
        "\x00report\x1b[31mFAIL\x1b[0m\x00"
        "\ud800\ufffd\x1b]0;title\x07\u009b31m\t\x85\u202e"
        "cafe\u0301 \ud55c\uae00\udc00\x1b[31"
    )

    def test_the_display_accent_store_pipeline_crosses_every_twin(self) -> None:
        async def run() -> tuple[str, str, str]:
            display = await tors.aio.strip_controls(
                self.PAYLOAD, mode="nonprintable", strip_ansi=True
            )
            accented = await tors.aio.strip_accents(display)
            return display, accented, await tors.aio.strip_unstorable(accented)

        display, accented, stored = asyncio.run(run())
        assert display == " reportFAIL \ufffd cafe\u0301 \ud55c\uae00 "
        assert accented == " reportFAIL \ufffd cafe \ud55c\uae00 "
        assert stored == " reportFAIL \ufffd cafe \ud55c\uae00 "

        # Same landing spot as the synchronous pipeline, and storable.
        assert stored == tors.strip_unstorable(
            tors.strip_accents(
                tors.strip_controls(self.PAYLOAD, mode="nonprintable", strip_ansi=True)
            )
        )
        for stage in (display, accented, stored):
            assert stage.encode("utf-8").decode("utf-8") == stage
        assert "\ud55c\uae00" in stored
        assert "\ufffd" in stored

"""Contract gate for ``tors.highlight``: snippet-provenance grounding —
WHERE the query's evidence sits in a chunk, as CHARACTER offsets into the
original text. The load-bearing property the whole surface stands on is the
offset round-trip: ``text[start:end]`` (Python codepoint slicing) must
exactly equal the returned ``text`` for every snippet, across every script
(CJK, accents NFC/NFD, emoji ZWJ, RTL, astral planes) — an offset that only
works for ASCII is a bug, not an edge case, so the property tests below
draw arbitrary Unicode text and query pairs and check the slice on each.

The scoring contract (ROUGE-W F1 over UAX #29-tokenized anchor runs,
expanded to their sentence when a single sentence encloses the whole run
and fits the budget) and its bounds are documented in
``src/grounding_impl.rs``; this file pins the behavior a consumer can rely
on, not the algorithm's internals.
"""

from __future__ import annotations

import unicodedata

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from reference import CROSS_UCD_CASEFOLD_PAIRS, reference_char_fold
from tors import highlight, word_bounds

_ANY_TEXT = st.text(max_size=300)
_ANY_QUERY = st.text(max_size=40)

# Terms planted into drawn text: words that ARE in the text, so the
# "every snippet contains a query term" invariant is exercisable.
_WORDS = ["embedding", "model", "café", "検索", "العقد", "torque", "naïve"]


def _is_cjk_char(ch: str) -> bool:
    """The grounding tokenizer's CJK ranges (grounding_impl::is_cjk)."""
    return (
        "\u3040" <= ch <= "\u30FF"  # Hiragana + Katakana
        or "\u3400" <= ch <= "\u4DBF"  # CJK Extension A
        or "\u4E00" <= ch <= "\u9FFF"  # CJK Unified Ideographs
        or "\uAC00" <= ch <= "\uD7AF"  # Hangul syllables
        or "\uF900" <= ch <= "\uFAFF"  # CJK Compatibility Ideographs
    )


class TestOffsetRoundTrip:
    """THE load-bearing property: every offset slices the original."""

    @settings(max_examples=300)
    @given(text=_ANY_TEXT, query=_ANY_QUERY)
    def test_offsets_slice_the_original_text(self, text: str, query: str) -> None:
        result = highlight(query, text, max_snippets=3, max_chars=400)
        for snippet in result["snippets"]:
            start, end = snippet["start"], snippet["end"]
            assert 0 <= start < end <= len(text), (start, end)
            # Python str slicing is codepoint-based: this is the exact
            # consumer operation.
            assert text[start:end] == snippet["text"]
        # The aggregate is the BEST snippet's score (0.0 when there are none),
        # not a sum or a mean: `max` over the same f64 values, so this is an
        # exact equality, not an approximation.
        assert result["score"] == max((s["score"] for s in result["snippets"]), default=0.0), result

    @settings(max_examples=200)
    @given(text=_ANY_TEXT, query=_ANY_QUERY, max_chars=st.integers(1, 500))
    def test_snippets_respect_the_char_budget(self, text: str, query: str, max_chars: int) -> None:
        result = highlight(query, text, max_snippets=4, max_chars=max_chars)
        bounds = word_bounds(text)
        for snippet in result["snippets"]:
            # A snippet is at least one token, never a fragment; the budget
            # bounds it once tokens fit (a single token longer than the
            # budget is the documented graceful floor).
            assert len(snippet["text"]) >= 1
            if len(snippet["text"]) > max_chars:
                # That floor is a SINGLE token, so an over-budget snippet must
                # sit inside one UAX #29 word segment of the original text and
                # never span several. `word_bounds` is the tokenizer's own
                # segmentation (the oracle the query-term property below uses);
                # containment rather than equality covers the CJK sub-split,
                # where one segment yields several tokens.
                start, end = snippet["start"], snippet["end"]
                assert any(s <= start and end <= e for s, e in bounds), snippet

    @settings(max_examples=200)
    @given(text=_ANY_TEXT, query=_ANY_QUERY, max_snippets=st.integers(1, 6))
    def test_snippets_are_ordered_and_non_overlapping(
        self, text: str, query: str, max_snippets: int
    ) -> None:
        result = highlight(query, text, max_snippets=max_snippets, max_chars=400)
        snippets = result["snippets"]
        assert len(snippets) <= max_snippets
        for i in range(len(snippets) - 1):
            earlier, later = snippets[i], snippets[i + 1]
            assert earlier["start"] < later["start"]
            assert earlier["end"] <= later["start"], "snippets must not overlap"

    def test_roundtrip_through_every_script_case(self) -> None:
        # The boundary-case battery, each hand-checked: CJK (unspaced),
        # NFC and NFD accents, ZWJ emoji, RTL, astral planes, combining
        # marks, and the mixed-script soup.
        cases = [
            ("検索対象の文書には重要な情報が含まれています。", "重要な情報"),
            ("このテキストを検索する", "キスト"),
            ("café au lait and the café again", "café"),
            ("cafe\u0301 au lait (NFD form)", "café"),  # NFC query, NFD text
            ("prefix 👨‍👩‍👧‍👦 family suffix", "family"),
            ("المادة رقم ٥ من القانون تنص على أن العقد ملزم", "العقد ملزم"),
            ("𝕌𝕟𝕚𝕔𝕠𝕕𝕖 target 𝕒𝕝𝕚𝕘𝕟𝕞𝕖𝕟𝕥", "target"),
            (" Wilde rätselhafte Fußbekleidung ", "Fußbekleidung"),
            ("emoji 🎉🎉🎉 then the term", "term"),
        ]
        for text, query in cases:
            for form in ("NFC", "NFD"):
                normalized = unicodedata.normalize(form, text)
                result = highlight(query, normalized, max_snippets=3, max_chars=400)
                for snippet in result["snippets"]:
                    start, end = snippet["start"], snippet["end"]
                    assert normalized[start:end] == snippet["text"], (text, form, snippet)


class TestScoring:
    @settings(max_examples=100)
    @given(text=_ANY_TEXT, query=_ANY_QUERY)
    def test_a_returned_snippet_always_contains_a_query_term(self, text: str, query: str) -> None:
        result = highlight(query, text, max_snippets=3, max_chars=400)
        # The oracle is the tokenizer's OWN notion of a term: tors.word_bounds
        # (UAX #29), the exact segmentation the scorer runs on, not a Python
        # regex: `\w+` glues "0¼" into one term while UAX #29 splits 0|¼
        # (U+00BC is WB=Other), and every such divergence is a false oracle
        # failure.  Segments are case-folded NFC to mirror the matcher: a
        # decomposed query segment must match the snippet's composed form, and
        # both sides fold per character through ``reference_char_fold`` (the
        # matcher's own tables), never ``str.lower``'s contextual Final_Sigma
        # rule over the whole string.
        terms = [reference_char_fold(query[s:e]) for s, e in word_bounds(query)]
        for snippet in result["snippets"]:
            body = reference_char_fold(snippet["text"])
            assert any(term in body for term in terms), snippet

    def test_final_sigma_matches_per_character_fold(self) -> None:
        # Greek Final_Sigma discriminates the fold POLICY. ``grounding_impl::fold``
        # lowers each character independently, so the query "ΑΣ" folds to "ασ"
        # and matches the text. The contextual ``str::to_lowercase`` rule a
        # regression would reintroduce folds it to "ας" instead and returns no
        # snippet at all.
        result = highlight("ΑΣ", "ασ", max_snippets=3, max_chars=400)
        assert [snippet["text"] for snippet in result["snippets"]] == ["ασ"]
        assert result["score"] > 0.0

    @pytest.mark.parametrize(
        ("upper", "lower"),
        [
            pytest.param(upper, lower, id=case_id)
            for case_id, upper, lower in CROSS_UCD_CASEFOLD_PAIRS
        ],
    )
    def test_cross_ucd_astral_pairs_match_active_fold_table(self, upper: str, lower: str) -> None:
        # Both halves of the cross-UCD story, asserted absolutely: a build whose
        # tables fold the pair matches the query to the text and returns the
        # lower spelling; a behind toolchain leaves both codepoints unassigned,
        # the tokenizer drops them as non-alphanumeric, and the answer is the
        # documented empty result.
        result = highlight(upper, lower, max_snippets=3, max_chars=400)
        if reference_char_fold(upper) == reference_char_fold(lower):
            assert [snippet["text"] for snippet in result["snippets"]] == [lower]
            assert result["score"] > 0.0
        else:
            assert result == {"snippets": [], "score": 0.0}

    def test_the_exact_match_scores_about_one(self) -> None:
        result = highlight(
            "lazy dog", "The quick brown fox jumps over the lazy dog.", max_snippets=3, max_chars=10
        )
        assert len(result["snippets"]) == 1
        assert result["snippets"][0]["text"] == "lazy dog"
        assert result["snippets"][0]["score"] > 0.99
        assert result["score"] == result["snippets"][0]["score"]

    def test_no_overlap_means_no_snippets_and_a_zero_score(self) -> None:
        result = highlight("zebra", "the quick brown fox", max_snippets=3, max_chars=400)
        assert result == {"snippets": [], "score": 0.0}

    def test_cjk_range_punctuation_is_token_free(self) -> None:
        # Green pin: CJK-range punctuation (U+30FB middle dot, U+3099) is
        # token-free under both tokenizer branches: the no-alphanumeric rule
        # drops it like any other punctuation, so token-free operands
        # highlight nothing at 0.0.
        for text in ["・", "\u3099", "・。", "。、", "「」", "〜"]:
            assert not any(ch.isalnum() for ch in text), repr(text)
            assert highlight(text, text) == {"snippets": [], "score": 0.0}, repr(text)
            assert highlight("term", text) == {"snippets": [], "score": 0.0}, repr(text)
            assert highlight(text, "some term here") == {
                "snippets": [],
                "score": 0.0,
            }, repr(text)

    def test_real_cjk_words_still_tokenize_through_the_punctuation_sweep(self) -> None:
        # The punctuation drop must not over-correct: real CJK morphemes
        # still anchor and score.
        result = highlight("日本", "日本語のテキスト")
        assert result["snippets"] and result["score"] > 0.0

    def test_case_folding_and_nfc_equivalence_do_not_block_matching(self) -> None:
        result = highlight(
            "EMBEDDING model", "The embedding MODEL runs fast.", max_snippets=3, max_chars=400
        )
        assert len(result["snippets"]) == 1
        # NFD text matches an NFC query (the fold canonicalizes).
        nfc = highlight("café", "the cafe\u0301 au lait", max_snippets=3, max_chars=400)
        nfd = highlight("cafe\u0301", "the café au lait", max_snippets=3, max_chars=400)
        assert len(nfc["snippets"]) == len(nfd["snippets"]) == 1

    def test_contiguous_term_runs_outrank_scattered_ones(self) -> None:
        # ROUGE-W's shaping, as a behavior: the passage with the terms
        # adjacent must outrank (and be picked ahead of) the same terms
        # spread through filler, at equal term coverage.
        spread = "alpha x y z beta and then more words follow here now"
        contiguous = "alpha beta and then more words follow here now"
        a = highlight("alpha beta", contiguous, max_snippets=1, max_chars=400)
        b = highlight("alpha beta", spread, max_snippets=1, max_chars=400)
        assert a["snippets"][0]["score"] > b["snippets"][0]["score"]


class TestSelection:
    def test_multiple_scattered_matches_yield_multiple_snippets(self) -> None:
        text = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima"
        result = highlight("alpha kilo", text, max_snippets=3, max_chars=12)
        assert len(result["snippets"]) == 2
        assert result["snippets"][0]["text"] == "alpha"
        assert result["snippets"][1]["text"] == "kilo"
        # The aggregate is the BEST snippet's score, not their sum — a
        # distinction only a multi-snippet result can observe, which the
        # random-Unicode property draws almost never produce.
        assert result["score"] == max(s["score"] for s in result["snippets"])
        assert result["score"] <= 1.0

    def test_max_snippets_caps_the_selection(self) -> None:
        text = ". ".join(f"Sentence about torques {i} here" for i in range(10))
        result = highlight("torques", text, max_snippets=2, max_chars=400)
        assert len(result["snippets"]) == 2
        result3 = highlight("torques", text, max_snippets=6, max_chars=400)
        assert len(result3["snippets"]) == 6

    def test_snippets_are_deterministic(self) -> None:
        text = "tick tock tick tock tick tock tick tock"
        assert highlight("tick", text, max_snippets=3, max_chars=400) == highlight(
            "tick", text, max_snippets=3, max_chars=400
        )

    def test_sentence_expansion_when_the_sentence_fits(self) -> None:
        text = "The quick brown fox jumps over the lazy dog."
        result = highlight("lazy dog", text, max_snippets=3, max_chars=400)
        assert result["snippets"][0]["text"] == text

    def test_sentence_expansion_preserves_word_straddling_sentence_boundary(self) -> None:
        # U+00B8 + '.' + U+00C0 is a single UAX #29 word span (0, 3) split across
        # two UAX #29 sentences: (0, 2) "¸." and (2, 3) "À".
        result = highlight("¸.À", "¸.À", max_snippets=3, max_chars=400)
        assert len(result["snippets"]) == 1
        assert result["snippets"][0]["text"] == "¸.À"
        assert (result["snippets"][0]["start"], result["snippets"][0]["end"]) == (0, 3)
        assert result["snippets"][0]["score"] == pytest.approx(1.0)
        assert result["score"] == pytest.approx(1.0)

        embedded = "x ¸.À y"
        embedded_res = highlight("¸.À", embedded, max_snippets=3, max_chars=400)
        assert len(embedded_res["snippets"]) == 1
        assert embedded_res["snippets"][0]["text"] == "¸.À"
        assert (embedded_res["snippets"][0]["start"], embedded_res["snippets"][0]["end"]) == (2, 5)
        assert embedded_res["snippets"][0]["score"] == pytest.approx(1.0)

        # Expanded sentences must score only tokens wholly contained within them.
        left = highlight("x", embedded, max_snippets=3, max_chars=400)
        assert left["snippets"][0]["text"] == "x ¸."
        assert left["snippets"][0]["score"] == pytest.approx(1.0)
        right = highlight("y", embedded, max_snippets=3, max_chars=400)
        assert right["snippets"][0]["text"] == "À y"
        assert right["snippets"][0]["score"] == pytest.approx(1.0)

    def test_a_snippet_always_keeps_at_least_one_token(self) -> None:
        result = highlight("content", "some content here", max_snippets=3, max_chars=1)
        assert result["snippets"][0]["text"] == "content"


class TestDegenerateInputs:
    @pytest.mark.parametrize(
        ("query", "text"),
        [
            ("", "some text"),
            ("some", ""),
            ("", ""),
            ("   !!!   ", "some text"),
            ("some", "   !!!   "),
        ],
    )
    def test_empty_and_token_free_inputs_return_the_empty_result(
        self, query: str, text: str
    ) -> None:
        assert highlight(query, text, max_snippets=3, max_chars=400) == {
            "snippets": [],
            "score": 0.0,
        }

    def test_zero_max_snippets_returns_the_empty_result(self) -> None:
        assert highlight("some", "some text", max_snippets=0, max_chars=400) == {
            "snippets": [],
            "score": 0.0,
        }

    def test_zero_max_chars_is_a_value_error(self) -> None:
        with pytest.raises(ValueError):
            highlight("some", "some text", max_snippets=3, max_chars=0)

    def test_negative_budgets_raise_value_error(self) -> None:
        with pytest.raises(ValueError, match="max_snippets"):
            highlight("some", "some text", max_snippets=-1, max_chars=400)
        with pytest.raises(ValueError, match="max_chars"):
            highlight("some", "some text", max_snippets=3, max_chars=-1)

    def test_index_only_int_likes_work_and_bools_are_rejected(self) -> None:
        class IndexOnly:
            def __init__(self, value: int) -> None:
                self._value = value

            def __index__(self) -> int:
                return self._value

        class BoolIndex:
            def __index__(self) -> int:
                return True  # type: ignore[return-value]

        expected = highlight(
            "lazy dog",
            "The quick brown fox jumps over the lazy dog.",
            max_snippets=1,
            max_chars=10,
        )
        got = highlight(
            "lazy dog",
            "The quick brown fox jumps over the lazy dog.",
            max_snippets=IndexOnly(1),  # type: ignore[arg-type]
            max_chars=IndexOnly(10),  # type: ignore[arg-type]
        )
        assert got == expected
        zero = highlight(
            "some",
            "some text",
            max_snippets=IndexOnly(0),  # type: ignore[arg-type]
            max_chars=IndexOnly(10),  # type: ignore[arg-type]
        )
        assert zero == {
            "snippets": [],
            "score": 0.0,
        }
        with pytest.raises(TypeError):
            highlight("some", "some text", max_snippets=True)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            highlight("some", "some text", max_chars=True)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            highlight("some", "some text", max_chars=BoolIndex())  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        ("query", "text"),
        [
            ("a", "a" * 10_000),  # one giant token: "a" is not a word in it
            ("a" * 10_000, "a"),  # query longer than the chunk
            # Lone surrogates are absent by design: CPython raises
            # UnicodeEncodeError encoding them before Rust sees any
            # bytes, so no extension API can ever accept them.
            ("𝕌" * 5000, "𝕌" * 5000),  # astral planes at scale
            ("e" * 200 + "́", "e" * 200 + "́"),  # combining mark at scale
        ],
    )
    def test_never_panics_on_hostile_input(self, query: str, text: str) -> None:
        result = highlight(query, text, max_snippets=3, max_chars=400)
        for snippet in result["snippets"]:
            assert text[snippet["start"] : snippet["end"]] == snippet["text"]

    def test_pathological_chunk_stays_bounded_and_correct(self) -> None:
        # A 560k-character adversarial repeat: the token cap bounds the
        # scan; the call completes and the snippets slice back exactly.
        text = "relevant term " * 40_000
        result = highlight("relevant term", text, max_snippets=3, max_chars=400)
        assert len(result["snippets"]) == 3
        for snippet in result["snippets"]:
            assert text[snippet["start"] : snippet["end"]] == snippet["text"]

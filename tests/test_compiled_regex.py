"""Contract gate for ``tors.CompiledRegex``: one caller-supplied pattern
compiled through the Rust ``regex`` crate, the linear-time answer to
``re.compile`` for a pattern that did not come from the same commit as the
text it scans.

The oracle discipline is Python's own ``re`` where the two engines genuinely
agree, which is the strongest reference available for a pattern surface: the
same regular-language reading, the same leftmost-first preference among
alternatives, and the same ``pos``/``finditer(pos)`` start semantics. The
rows below are restricted to the agreed subset (non-empty matches, no
backreferences or lookaround, ASCII ``\\w``/``\\b`` data, ``$`` only under
``multi_line``) and the divergence is pinned explicitly:

* the Rust engine does not report an empty match at the previous match's end
  (Python's ``re`` does), so ``CompiledRegex("a*").find_spans("a")`` is
  ``[(0, 1)]`` while ``re.findall("a*", "a")`` is ``["a", ""]``;
* backreferences and lookaround do not exist: they are refused at parse time,
  which is exactly what makes a hostile pattern a bounded ``O(m * n)`` cost.

Everything the claimed outcome promises is pinned here: the four scan
spellings, their codepoint indexing, ``start``, the fail-closed match and
output limits, the literal ``replace_all`` splice and its identity contract,
the option flags, the ``ValueError.kind`` taxonomy, the ``__repr__``, and the
fold -> find -> unfold composition the surface exists for.
"""

from __future__ import annotations

import re
import sys
import threading

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import tors

# Rows where Python's `re` and the Rust engine agree: every pattern must be
# incapable of matching the empty string, so the empty-match adjacency rule
# (pinned separately below) never enters the comparison.
_SHARED_GRAMMAR: list[tuple[str, str]] = [
    (r"\d+", "order 12 shipped 345 times, then 0"),
    (r"[A-Z]{2,4}", "ABC abcde ABCD X"),
    (r"\b\w+@\w+\.\w+\b", "mail a.b@example.com and x@y.io"),
    (r"v\d+(?:\.\d+)+", "v1.2 and v10.20.30 and v1"),
    (r"colou?r", "color colour colors"),
    (r"a|ab", "ab a abab"),
    (r".{3}", "abcdefg\nhij"),
    (r"\s+", "a  b\tc\nd"),
    (r"[aeiou]{2,}", "queueing audio"),
    (r"café|\w+@\w+", "café x@y"),
]

_RE_FLAGS = {
    "case_insensitive": re.IGNORECASE,
    "multi_line": re.MULTILINE,
    "dot_matches_new_line": re.DOTALL,
}


class TestSharedGrammarParity:
    """The scan spellings against Python's ``re`` over the agreed subset."""

    @pytest.mark.parametrize(("pattern", "text"), _SHARED_GRAMMAR)
    def test_find_spans_matches_re_finditer(self, pattern: str, text: str) -> None:
        expected = [match.span() for match in re.finditer(pattern, text)]
        assert tors.CompiledRegex(pattern).find_spans(text) == expected

    @pytest.mark.parametrize(("pattern", "text"), _SHARED_GRAMMAR)
    def test_search_and_is_match_match_re_search(self, pattern: str, text: str) -> None:
        compiled = tors.CompiledRegex(pattern)
        expected = re.search(pattern, text)
        assert compiled.search(text) == (expected.span() if expected else None)
        assert compiled.is_match(text) is (expected is not None)

    @pytest.mark.parametrize(("pattern", "text"), _SHARED_GRAMMAR)
    @pytest.mark.parametrize("requested_start", [0, 1, 4, 12])
    def test_start_matches_re_pos_semantics(
        self, pattern: str, text: str, requested_start: int
    ) -> None:
        # Python's `pos` and this surface's `start` mean the same thing: a
        # match never starts before it, while anchors and boundaries still
        # see the whole text.
        pos = min(requested_start, len(text))
        compiled = tors.CompiledRegex(pattern)
        expected = [match.span() for match in re.compile(pattern).finditer(text, pos)]
        assert compiled.find_spans(text, start=pos) == expected
        found = re.compile(pattern).search(text, pos)
        assert compiled.search(text, start=pos) == (found.span() if found else None)

    @pytest.mark.parametrize(("pattern", "text"), _SHARED_GRAMMAR)
    def test_replace_all_matches_re_sub_with_a_literal(self, pattern: str, text: str) -> None:
        expected = re.sub(pattern, lambda _match: "<X>", text)
        assert tors.CompiledRegex(pattern).replace_all(text, "<X>") == expected


@given(st.text(alphabet="ab1- .", max_size=60))
@settings(max_examples=50, deadline=None)
def test_find_spans_property_matches_re(text: str) -> None:
    pattern = r"[a-z]+|\d+"
    expected = [match.span() for match in re.finditer(pattern, text)]
    assert tors.CompiledRegex(pattern).find_spans(text) == expected


@given(st.text(alphabet="ab1- .", max_size=60))
@settings(max_examples=50, deadline=None)
def test_replace_all_property_is_the_literal_substitution(text: str) -> None:
    pattern = r"[a-z]+|\d+"
    expected = re.sub(pattern, lambda _match: "[R]", text)
    assert tors.CompiledRegex(pattern).replace_all(text, "[R]") == expected


class TestSpanSemantics:
    def test_spans_are_codepoint_indices_into_the_argument(self) -> None:
        text = "🎉v1.2🎉 v9.9"
        spans = tors.CompiledRegex(r"v\d+\.\d+").find_spans(text)
        assert spans == [(1, 5), (7, 11)]
        assert [text[start:end] for start, end in spans] == ["v1.2", "v9.9"]

    def test_an_empty_match_at_the_previous_end_is_not_reported(self) -> None:
        # The engine's find_iter rule, documented in docs/api.md: after a
        # match ending at index 1, the empty match at 1 would overlap that
        # boundary and is skipped. Python's `re` reports it, the one
        # deliberate divergence the shared-grammar rows avoid.
        assert tors.CompiledRegex("a*").find_spans("a") == [(0, 1)]
        assert re.findall("a*", "a") == ["a", ""]
        # With no preceding non-empty match, empty matches are reported at
        # every position.
        assert tors.CompiledRegex("x*").find_spans("abc") == [
            (0, 0),
            (1, 1),
            (2, 2),
            (3, 3),
        ]
        assert tors.CompiledRegex("x*").search("abc") == (0, 0)

    def test_empty_matches_from_a_nonzero_start_follow_the_engine(self) -> None:
        compiled = tors.CompiledRegex("a*")
        assert compiled.find_spans("aa", start=1) == [(1, 2)]
        assert compiled.find_spans("aa", start=2) == [(2, 2)]
        assert tors.CompiledRegex("").find_spans("éa", start=1) == [(1, 1), (2, 2)]

    def test_an_empty_pattern_splices_every_position(self) -> None:
        assert tors.CompiledRegex("").replace_all("ab", "-") == "-a-b-"
        assert tors.CompiledRegex("a*").replace_all("a", "-") == "-"

    def test_start_at_the_end_is_legal_and_greater_is_invalid(self) -> None:
        compiled = tors.CompiledRegex(r"x*")
        assert compiled.find_spans("abc", start=3) == [(3, 3)]
        assert tors.CompiledRegex("a").find_spans("abc", start=3) == []
        with pytest.raises(ValueError) as raised:
            compiled.find_spans("abc", start=4)
        assert raised.value.kind == "invalid_argument"
        assert "start must be <= 3" in str(raised.value)

    def test_context_before_start_stays_visible_to_boundaries(self) -> None:
        # `\b` sees the preceding scalar, so starting mid-word does not
        # invent a boundary that a sliced search would.
        compiled = tors.CompiledRegex(r"\bchew\b")
        assert compiled.is_match("eschew", start=2) is False
        assert compiled.is_match("a chew", start=2) is True

    @pytest.mark.parametrize("count", [4096, 4097, 8193])
    def test_find_spans_exact_across_chunked_marshalling_boundaries(self, count: int) -> None:
        text = "ab" * count
        expected = [(2 * i, 2 * i + 1) for i in range(count)]
        assert tors.CompiledRegex("a").find_spans(text) == expected

    def test_documented_dialect_differences_from_python_re(self) -> None:
        # `$` without multi_line does not match before a trailing newline.
        assert tors.CompiledRegex(r"a$").is_match("a\n") is False
        assert re.search(r"a$", "a\n") is not None

        # `\w` follows UAX #18: includes combining marks, excludes non-decimal numerals.
        assert tors.CompiledRegex(r"^\w+$").is_match("a\u0301") is True
        assert re.search(r"^\w+$", "a\u0301") is None
        assert tors.CompiledRegex(r"^\w+$").is_match("\u00b2") is False
        assert re.search(r"^\w+$", "\u00b2") is not None

        # `\s` matches Unicode White_Space, excluding ASCII control separators.
        ws = tors.CompiledRegex(r"\s")
        for control in ("\x1c", "\x1d", "\x1e", "\x1f"):
            assert ws.is_match(control) is False
            assert re.search(r"\s", control) is not None


class TestArgumentDomain:
    @pytest.mark.parametrize("start", [-1, -10])
    def test_a_negative_start_is_an_invalid_argument(self, start: int) -> None:
        with pytest.raises(ValueError) as raised:
            tors.CompiledRegex("a").find_spans("abc", start=start)
        assert raised.value.kind == "invalid_argument"

    @pytest.mark.parametrize("value", [True, False, "0", 1.5, None])
    def test_a_non_int_argument_is_a_type_error(self, value: object) -> None:
        with pytest.raises(TypeError):
            tors.CompiledRegex("a").is_match("abc", start=value)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            tors.CompiledRegex("a").find_spans("abc", max_matches=value)  # type: ignore[arg-type]

    def test_max_matches_fails_closed_on_the_next_match(self) -> None:
        compiled = tors.CompiledRegex("a")
        assert len(compiled.find_spans("a" * 10, max_matches=10)) == 10
        with pytest.raises(ValueError) as raised:
            compiled.find_spans("a" * 10, max_matches=9)
        assert raised.value.kind == "match_limit_exceeded"
        with pytest.raises(ValueError) as replaced:
            compiled.replace_all("a" * 10, "b", max_matches=9)
        assert replaced.value.kind == "match_limit_exceeded"

    def test_the_match_limit_counts_only_reported_empty_matches(self) -> None:
        assert tors.CompiledRegex("a*").find_spans("a", max_matches=1) == [(0, 1)]
        with pytest.raises(ValueError) as raised:
            tors.CompiledRegex("").find_spans("a", max_matches=1)
        assert raised.value.kind == "match_limit_exceeded"
        with pytest.raises(ValueError) as replaced:
            tors.CompiledRegex("").replace_all("a", "-", max_matches=1)
        assert replaced.value.kind == "match_limit_exceeded"

    @pytest.mark.parametrize("max_matches", [0, -1, 2_000_001])
    def test_max_matches_outside_its_range_is_an_invalid_argument(
        self, max_matches: int
    ) -> None:
        with pytest.raises(ValueError) as raised:
            tors.CompiledRegex("a").find_spans("aaa", max_matches=max_matches)
        assert raised.value.kind == "invalid_argument"

    def test_the_largest_match_budget_is_valid(self) -> None:
        assert tors.CompiledRegex("a").find_spans("a", max_matches=2_000_000) == [(0, 1)]

    def test_int_like_arguments_are_accepted(self) -> None:
        class Index:
            def __index__(self) -> int:
                return 2

        compiled = tors.CompiledRegex("a")
        assert compiled.find_spans("aaa", start=Index()) == [(2, 3)]
        assert compiled.find_spans("aa", max_matches=Index()) == [(0, 1), (1, 2)]

    def test_caller_index_value_error_propagates_untouched_without_kind(self) -> None:
        sentinel = ValueError("caller index failed")

        class RaisingIndex:
            def __index__(self) -> int:
                raise sentinel

        bad = RaisingIndex()
        compiled = tors.CompiledRegex("a")
        calls = (
            lambda: compiled.is_match("a", start=bad),  # type: ignore[arg-type]
            lambda: compiled.search("a", start=bad),  # type: ignore[arg-type]
            lambda: compiled.find_spans("a", start=bad),  # type: ignore[arg-type]
            lambda: compiled.find_spans("a", max_matches=bad),  # type: ignore[arg-type]
            lambda: compiled.replace_all("a", "b", max_matches=bad),  # type: ignore[arg-type]
            lambda: tors.CompiledRegex("a", size_limit=bad),  # type: ignore[arg-type]
            lambda: tors.CompiledRegex("a", dfa_size_limit=bad),  # type: ignore[arg-type]
        )
        for call in calls:
            with pytest.raises(ValueError) as raised:
                call()
            assert raised.value is sentinel
            assert getattr(raised.value, "kind", None) is None


class TestReplaceAll:
    def test_the_replacement_is_literal(self) -> None:
        # Captures are not exposed: `$1`, `$$`, and `\1` are the characters
        # they spell: no expansion, no escaping.
        replacement = r"$1 $$ \1"
        assert (
            tors.CompiledRegex(r"[0-9]").replace_all("a1b2", replacement)
            == f"a{replacement}b{replacement}"
        )

    def test_the_identity_contract_shares_the_argument(self) -> None:
        text = "nothing to see"
        assert tors.CompiledRegex("zzz").replace_all(text, "*") is text
        # A replacement that reconstructs the input is the identity too.
        same = "to"
        assert tors.CompiledRegex("to").replace_all(same, "to") is same

    def test_a_surrogate_bearing_input_is_never_the_argument(self) -> None:
        text = "a\ud800b"
        out = tors.CompiledRegex("b").replace_all(text, "X")
        assert out == "a\ufffdX"
        assert out is not text

    def test_the_output_ceiling_is_exact(self) -> None:
        ceiling = 32 * 1024 * 1024
        compiled = tors.CompiledRegex("a")
        # An output exactly at the ceiling is allowed.
        assert len(compiled.replace_all("a", "y" * ceiling)) == ceiling
        with pytest.raises(ValueError) as raised:
            compiled.replace_all("a", "y" * (ceiling + 1))
        assert raised.value.kind == "output_limit_exceeded"
        assert str(ceiling + 1) in str(raised.value)

        # The ceiling is UTF-8 bytes, not Python's character count.
        with pytest.raises(ValueError) as multibyte:
            compiled.replace_all("a", "🎉" * (ceiling // 4 + 1))
        assert multibyte.value.kind == "output_limit_exceeded"
        assert str(ceiling + 4) in str(multibyte.value)


class TestCompilation:
    def test_the_pattern_property_is_the_constructor_argument(self) -> None:
        pattern = r"(?m)^\s*#\s*([\w-]+)"
        assert tors.CompiledRegex(pattern).pattern == pattern

    def test_repr_uses_python_repr_quoting(self) -> None:
        assert repr(tors.CompiledRegex("a+b")) == "CompiledRegex('a+b')"
        awkward = "a\nb'c"
        assert repr(tors.CompiledRegex(awkward)) == f"CompiledRegex({awkward!r})"

    def test_repr_shows_only_the_true_flags_in_fixed_order(self) -> None:
        assert (
            repr(tors.CompiledRegex("^x", multi_line=True, dot_matches_new_line=True))
            == "CompiledRegex('^x', multi_line=True, dot_matches_new_line=True)"
        )
        assert (
            repr(
                tors.CompiledRegex(
                    "a",
                    case_insensitive=True,
                    multi_line=True,
                    dot_matches_new_line=True,
                )
            )
            == "CompiledRegex('a', case_insensitive=True, multi_line=True, "
            "dot_matches_new_line=True)"
        )

    def test_a_long_pattern_is_truncated_in_the_repr(self) -> None:
        truncated = ("a" * 64) + "..."
        assert repr(tors.CompiledRegex("a" * 70)) == f"CompiledRegex({truncated!r})"
        # Exactly at the limit nothing is cut.
        exact = "a" * 64
        assert repr(tors.CompiledRegex(exact)) == f"CompiledRegex({exact!r})"

    @pytest.mark.parametrize(
        ("flag", "pattern", "text"),
        [
            ("case_insensitive", "abc", "ABC abc"),
            ("multi_line", "^b", "a\nb"),
            ("dot_matches_new_line", "a.b", "a\nb"),
        ],
    )
    def test_each_flag_matches_re_with_the_same_flag(
        self, flag: str, pattern: str, text: str
    ) -> None:
        expected = [match.span() for match in re.finditer(pattern, text, _RE_FLAGS[flag])]
        assert tors.CompiledRegex(pattern, **{flag: True}).find_spans(text) == expected

    def test_flags_default_off(self) -> None:
        assert tors.CompiledRegex("abc").is_match("ABC") is False
        assert tors.CompiledRegex("^b").is_match("a\nb") is False
        assert tors.CompiledRegex("a.b").is_match("a\nb") is False

    def test_a_pattern_over_the_byte_ceiling_is_refused(self) -> None:
        with pytest.raises(ValueError) as raised:
            tors.CompiledRegex("a" * (64 * 1024 + 1))
        assert raised.value.kind == "pattern_too_long"
        # The ceiling boundary itself is accepted.
        assert tors.CompiledRegex("a" * (64 * 1024)).pattern == "a" * (64 * 1024)
        # A pattern below the ceiling in characters can still exceed it in bytes.
        with pytest.raises(ValueError) as multibyte:
            tors.CompiledRegex("🎉" * (16 * 1024 + 1))
        assert multibyte.value.kind == "pattern_too_long"

    def test_unsupported_constructs_are_syntax_errors(self) -> None:
        # Lookaround and backreferences are what a backtracking engine is
        # exploited with, and the engine refuses both at parse time.
        for pattern in [r"a(?=b)", r"(?<!a)b", r"(a)\1", "["]:
            with pytest.raises(ValueError) as raised:
                tors.CompiledRegex(pattern)
            assert raised.value.kind == "syntax", pattern

    def test_a_deeply_nested_pattern_hits_the_pinned_nesting_limit(self) -> None:
        exact = "(" * 250 + "a" + ")" * 250
        assert tors.CompiledRegex(exact).pattern == exact
        with pytest.raises(ValueError) as raised:
            tors.CompiledRegex("(" * 251 + "a" + ")" * 251)
        assert raised.value.kind == "syntax"
        assert "nested" in str(raised.value)

    @pytest.mark.skipif(
        sys.maxsize <= 2**32,
        reason="the engine's size accounting this row pins differs on 32-bit targets "
        "(upstream's own size-limit test carries the same gate)",
    )
    def test_a_program_over_its_size_limit_is_compiled_too_big(self) -> None:
        with pytest.raises(ValueError) as raised:
            tors.CompiledRegex(r"\w", size_limit=45_000)
        assert raised.value.kind == "compiled_too_big"

    def test_the_size_limits_are_ceilings_too(self) -> None:
        assert tors.CompiledRegex("a", size_limit=10 * 1024 * 1024).pattern == "a"
        assert tors.CompiledRegex("a", dfa_size_limit=2 * 1024 * 1024).pattern == "a"
        for kwargs in [
            {"size_limit": 10 * 1024 * 1024 + 1},
            {"dfa_size_limit": 2 * 1024 * 1024 + 1},
            {"size_limit": -1},
            {"dfa_size_limit": -1},
        ]:
            with pytest.raises(ValueError) as raised:
                tors.CompiledRegex("a", **kwargs)
            assert raised.value.kind == "invalid_argument", kwargs

    @pytest.mark.parametrize("limit_name", ["size_limit", "dfa_size_limit"])
    def test_a_zero_size_limit_is_the_engines_call_not_a_bad_argument(
        self, limit_name: str
    ) -> None:
        try:
            tors.CompiledRegex("a", **{limit_name: 0})
        except ValueError as error:
            assert error.kind != "invalid_argument"

    def test_inline_ascii_mode_is_available_without_a_unicode_option(self) -> None:
        assert tors.CompiledRegex(r"(?-u:\w)+").find_spans("abcé_") == [(0, 3), (4, 5)]


class TestSharedInstance:
    def test_a_frozen_instance_rejects_attribute_assignment(self) -> None:
        compiled = tors.CompiledRegex("a")
        with pytest.raises(AttributeError):
            compiled.pattern = "b"  # type: ignore[misc]

    def test_one_instance_serves_concurrent_threads(self) -> None:
        compiled = tors.CompiledRegex(r"\d+")
        text = "a1 b22 c333 " * 200
        expected = [match.span() for match in re.finditer(r"\d+", text)]
        results: list[list[tuple[int, int]]] = []
        lock = threading.Lock()
        barrier = threading.Barrier(4)

        def scan() -> None:
            barrier.wait(timeout=5)
            found = compiled.find_spans(text)
            with lock:
                results.append(found)

        threads = [threading.Thread(target=scan) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert results == [expected] * 4


class TestFoldComposition:
    """The surface's reason to exist: a detector scans folded text and maps
    the hit back to the source text it must report on."""

    def test_fold_find_then_unfold_reports_the_source_span(self) -> None:
        # A zero-width space spliced into a ticket id: a plain scan misses it,
        # the evasion fold drops it, and the compiled scan finds the id in the
        # folded text. `unfold_spans` maps the hit back to the source.
        pattern = r"\b[A-Z]{3}-\d{4}\b"
        source = "ref A\u200bBC-1234 end"
        assert re.search(pattern, source) is None

        folded = tors.fold_with_offsets(source, mode="nfkc_renderless")
        folded_spans = tors.CompiledRegex(pattern).find_spans(folded.text)
        assert [folded.text[start:end] for start, end in folded_spans] == ["ABC-1234"]

        source_spans = tors.unfold_spans(folded, folded_spans)
        assert source_spans == [(4, 13)]
        (start, end), = source_spans
        assert source[start:end] == "A\u200bBC-1234"

    def test_an_identity_fold_passes_spans_through(self) -> None:
        source = "plain ABC-1234 text"
        folded = tors.fold_with_offsets(source)
        assert folded.origins is None
        spans = tors.CompiledRegex(r"[A-Z]{3}-\d{4}").find_spans(folded.text)
        assert tors.unfold_spans(folded, spans) == spans
        assert source[spans[0][0] : spans[0][1]] == "ABC-1234"

    def test_a_canonical_fold_then_find_then_unfold_reports_the_source_span(
        self,
    ) -> None:
        # Canonical text the detector's plain pattern would miss: a typographic
        # dash and a sharp s. Typographic folding and full case folding make
        # the ASCII spelling appear, the compiled scan finds it, and
        # `unfold_spans` maps it back onto the whole original spelling.
        pattern = r"strasse-\d{4}"
        source = "ref Stra\u00dfe\u20131234 end"
        assert re.search(pattern, source) is None

        folded = tors.fold_with_offsets(
            source, mode="minimal", fold_typographic=True, casefold=True
        )
        assert folded.text == "ref strasse-1234 end"
        folded_spans = tors.CompiledRegex(pattern).find_spans(folded.text)
        assert [folded.text[start:end] for start, end in folded_spans] == ["strasse-1234"]

        source_spans = tors.unfold_spans(folded, folded_spans)
        assert source_spans == [(4, 15)]
        (start, end), = source_spans
        assert source[start:end] == "Stra\u00dfe\u20131234"

    def test_a_collapsed_whitespace_run_unfolds_to_its_whole_source(self) -> None:
        # The folded scan sees one space; the source holds a run of them, and
        # `origin_ends` is what lets the mapped span cover all of it.
        pattern = r"ACME\s+Corp"
        source = "at ACME \t\u00a0  Corp today"

        folded = tors.fold_with_offsets(source, mode="minimal", collapse_whitespace=True)
        assert folded.text == "at ACME Corp today"
        assert folded.origin_ends is not None
        folded_spans = tors.CompiledRegex(pattern).find_spans(folded.text)
        assert len(folded_spans) == 1

        (start, end), = tors.unfold_spans(folded, folded_spans)
        assert source[start:end] == "ACME \t\u00a0  Corp"

    def test_compact_alnum_finds_a_punctuation_spliced_token(self) -> None:
        # An attacker splices punctuation inside the token; the compact fold
        # keeps only letters and digits, the scan finds the id, and the mapped
        # span covers the punctured original.
        source = "ref ABC-12\u200b34 end"
        folded = tors.fold_with_offsets(source, mode="compact_alnum")
        assert folded.text == "refABC1234end"
        spans = tors.CompiledRegex(r"ABC1234").find_spans(folded.text)
        assert len(spans) == 1
        (start, end), = tors.unfold_spans(folded, spans)
        assert source[start:end] == "ABC-12\u200b34"

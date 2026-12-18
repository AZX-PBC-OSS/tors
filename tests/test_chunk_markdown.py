"""Contract gate for ``tors.chunk_markdown``: section-aware Markdown chunking
into offset-only ``MarkdownChunk`` dicts.

The public contract pinned here:

- Return shape is exactly ``{start, end, section_path}`` with no ``text`` key.
  ``start`` and ``end`` are Python ``str`` index (codepoint) offsets and
  ``text[start:end]`` is the verbatim chunk slice.
- ATX heading stacks build ``section_path`` (preamble is ``()``); empty
  headings add no breadcrumb segment; duplicate sibling headings stay distinct
  sections; consecutive and trailing headings are not dropped.
- Closed and unclosed fenced code blocks and GFM pipe tables stay atomic, with
  an oversized atomic block emitted alone as the documented single-block
  budget exception. Column-mismatched tables fall back to prose.
- Prose splits at sentence boundaries first, then word boundaries, then whole
  grapheme clusters. Greedy packing lets a heading ride with its opening prose.
- Overlap is word-aligned and confined to one section, never repeats an atomic
  block, declines rather than stalling, and still makes strict forward progress
  at ``overlap = max_chars - 1``.
- ``max_chars`` and ``overlap`` validate through the shared ``__index__``
  protocol before the empty or whitespace-only early return.
"""

from __future__ import annotations

import gc

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import tors

# ---------------------------------------------------------------------------
# Shared assertions
# ---------------------------------------------------------------------------


def _slices(text: str, chunks: list[tors.MarkdownChunk]) -> list[str]:
    return [text[chunk["start"] : chunk["end"]] for chunk in chunks]


def _paths(chunks: list[tors.MarkdownChunk]) -> list[tuple[str, ...]]:
    return [chunk["section_path"] for chunk in chunks]


def _assert_well_formed(text: str, chunks: list[tors.MarkdownChunk]) -> None:
    previous_start = -1
    previous_end = -1
    for chunk in chunks:
        assert set(chunk) == {"start", "end", "section_path"}
        start = chunk["start"]
        end = chunk["end"]
        assert isinstance(start, int) and isinstance(end, int)
        assert 0 <= start < end <= len(text)
        assert text[start:end]
        assert start > previous_start, "chunk start did not strictly advance"
        assert end > previous_end, "chunk end did not strictly advance"
        path = chunk["section_path"]
        assert isinstance(path, tuple)
        assert len(path) <= 6
        assert all(isinstance(title, str) and title for title in path)
        previous_start = start
        previous_end = end


# ---------------------------------------------------------------------------
# Public surface and argument contract
# ---------------------------------------------------------------------------


class TestPublicSurface:
    def test_chunk_markdown_is_exported_and_markdown_chunk_is_type_only(self) -> None:
        assert "chunk_markdown" in tors.__all__
        assert callable(tors.chunk_markdown)
        assert "MarkdownChunk" not in tors.__all__
        assert tors.MarkdownChunk is tors._types.MarkdownChunk

    def test_return_shape_is_offset_only(self) -> None:
        text = "# Title\n\nbody text"
        chunks = tors.chunk_markdown(text, 100)
        assert chunks == [{"start": 0, "end": len(text), "section_path": ("Title",)}]
        # The pre-sized fill must restore ordinary cyclic-GC tracking.
        assert gc.is_tracked(chunks)
        chunk = chunks[0]
        assert set(chunk) == {"start", "end", "section_path"}
        assert "text" not in chunk
        assert isinstance(chunk["section_path"], tuple)
        assert all(isinstance(title, str) for title in chunk["section_path"])

    def test_large_results_preserve_offsets_and_section_paths(self) -> None:
        text = "# H\n" + "a" * 4_097
        chunks = tors.chunk_markdown(text, 1)

        expected_spans = [(0, 1), (1, 2), (2, 3)] + [
            (index, index + 1) for index in range(4, len(text))
        ]
        assert [(chunk["start"], chunk["end"]) for chunk in chunks] == expected_spans
        assert {chunk["section_path"] for chunk in chunks} == {("H",)}
        assert gc.is_tracked(chunks)


class TestArgumentContract:
    def test_empty_and_whitespace_only_text_return_no_chunks(self) -> None:
        for text in ["", "\n", "   \n\t\r\n", " \u00a0 "]:
            assert tors.chunk_markdown(text, 5) == []

    def test_invalid_budgets_raise_value_error_with_family_messages(self) -> None:
        with pytest.raises(ValueError, match="max_chars must be >= 1") as exc:
            tors.chunk_markdown("hello", 0)
        assert type(exc.value) is ValueError
        with pytest.raises(ValueError, match="max_chars must be >= 1"):
            tors.chunk_markdown("hello", -1)
        with pytest.raises(ValueError, match="overlap must be >= 0"):
            tors.chunk_markdown("hello", 5, overlap=-1)
        with pytest.raises(ValueError, match="overlap must be < max_chars") as exc:
            tors.chunk_markdown("hello world", 5, overlap=5)
        assert type(exc.value) is ValueError
        with pytest.raises(ValueError, match="overlap must be < max_chars"):
            tors.chunk_markdown("hello world", 5, overlap=6)

    @pytest.mark.parametrize("value", [True, False], ids=["true", "false"])
    def test_bool_budgets_raise_type_error(self, value: bool) -> None:
        with pytest.raises(TypeError, match="max_chars must be an int, not bool"):
            tors.chunk_markdown("hello", value)  # type: ignore[arg-type]
        with pytest.raises(TypeError, match="overlap must be an int, not bool"):
            tors.chunk_markdown("hello", 5, overlap=value)  # type: ignore[arg-type]

    def test_index_protocol_result_is_validated(self) -> None:
        class BoolIndex:
            def __index__(self) -> bool:
                return True  # type: ignore[return-value]

        class NonIntIndex:
            def __index__(self) -> object:
                return "2"

        with pytest.raises(TypeError, match="max_chars must be an int, not bool"):
            tors.chunk_markdown("hello", BoolIndex())  # type: ignore[arg-type]
        with pytest.raises(TypeError, match="overlap must be an int, not bool"):
            tors.chunk_markdown("hello", 5, overlap=BoolIndex())  # type: ignore[arg-type]
        with pytest.raises(TypeError, match="max_chars must be an int"):
            tors.chunk_markdown("hello", NonIntIndex())  # type: ignore[arg-type]
        with pytest.raises(TypeError, match="overlap must be an int"):
            tors.chunk_markdown("hello", 5, overlap=NonIntIndex())  # type: ignore[arg-type]

    def test_index_only_int_likes_are_accepted(self) -> None:
        class IndexOnly:
            def __init__(self, value: int) -> None:
                self.value = value

            def __index__(self) -> int:
                return self.value

        text = "# Heading\nalpha beta gamma delta"
        assert tors.chunk_markdown(text, IndexOnly(20)) == tors.chunk_markdown(text, 20)
        assert tors.chunk_markdown(text, 20, overlap=IndexOnly(3)) == tors.chunk_markdown(
            text, 20, overlap=3
        )

    @pytest.mark.parametrize("value", [2**100, -(2**100)], ids=["past-usize", "negative-huge"])
    def test_out_of_range_budgets_are_plain_value_errors(self, value: int) -> None:
        with pytest.raises(ValueError, match="max_chars") as exc:
            tors.chunk_markdown("hello", value)
        assert type(exc.value) is ValueError
        with pytest.raises(ValueError, match="overlap") as exc:
            tors.chunk_markdown("hello", 5, overlap=value)
        assert type(exc.value) is ValueError

    def test_huge_negative_budget_keeps_the_family_diagnostic(self) -> None:
        huge_negative = -(10**5000)
        with pytest.raises(ValueError, match="max_chars must be >= 1") as exc:
            tors.chunk_markdown("hello", huge_negative)
        assert type(exc.value) is ValueError
        with pytest.raises(ValueError, match="overlap must be >= 0") as exc:
            tors.chunk_markdown("hello", 5, overlap=huge_negative)
        assert type(exc.value) is ValueError

    def test_index_protocol_dispatches_once_and_propagates_caller_errors(self) -> None:
        class CountingIndex:
            calls = 0

            def __index__(self) -> int:
                type(self).calls += 1
                return 20

        class Violation(RuntimeError):
            pass

        class RaisingIndex:
            def __index__(self) -> int:
                raise Violation("caller-owned failure")

        text = "# Heading\nalpha beta gamma delta"
        assert tors.chunk_markdown(text, CountingIndex()) == tors.chunk_markdown(text, 20)
        assert CountingIndex.calls == 1
        with pytest.raises(Violation, match="caller-owned failure"):
            tors.chunk_markdown(text, RaisingIndex())
        with pytest.raises(Violation, match="caller-owned failure"):
            tors.chunk_markdown(text, 20, overlap=RaisingIndex())

    @pytest.mark.parametrize("text", ["", "   \n\t"])
    def test_validation_precedes_the_empty_text_return(self, text: str) -> None:
        with pytest.raises(ValueError, match="max_chars must be >= 1"):
            tors.chunk_markdown(text, 0)
        with pytest.raises(ValueError, match="overlap must be >= 0"):
            tors.chunk_markdown(text, 5, overlap=-1)
        with pytest.raises(ValueError, match="overlap must be < max_chars"):
            tors.chunk_markdown(text, 5, overlap=5)
        with pytest.raises(TypeError, match="max_chars must be an int, not bool"):
            tors.chunk_markdown(text, True)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="max_chars is out of range"):
            tors.chunk_markdown(text, 2**100)

    def test_lone_surrogate_text_error_precedes_budget_validation(self) -> None:
        with pytest.raises(UnicodeEncodeError) as exc:
            tors.chunk_markdown("bad \udcff text", 0)
        assert type(exc.value) is UnicodeEncodeError

    def test_overlap_is_keyword_only(self) -> None:
        with pytest.raises(TypeError):
            tors.chunk_markdown("hello", 5, 1)  # type: ignore[call-arg]


# ---------------------------------------------------------------------------
# Headings, section paths, and packing
# ---------------------------------------------------------------------------


class TestHeadingsAndSections:
    def test_preamble_has_an_empty_section_path(self) -> None:
        text = "intro paragraph\n\n# Title\n\nbody"
        chunks = tors.chunk_markdown(text, 1000)
        assert _slices(text, chunks) == ["intro paragraph", "# Title\n\nbody"]
        assert _paths(chunks) == [(), ("Title",)]

    def test_heading_stack_transitions_track_the_section_path(self) -> None:
        text = "# One\n\na\n\n### Three\n\nb\n\n## Two\n\nc\n\n# Again\n\nd"
        chunks = tors.chunk_markdown(text, 1000)
        assert _paths(chunks) == [
            ("One",),
            ("One", "Three"),
            ("One", "Two"),
            ("Again",),
        ]
        assert _slices(text, chunks) == [
            "# One\n\na",
            "### Three\n\nb",
            "## Two\n\nc",
            "# Again\n\nd",
        ]

    def test_empty_headings_are_omitted_from_the_section_path(self) -> None:
        text = "# A\n\n##\n\nx\n\n## ###\n\ny"
        chunks = tors.chunk_markdown(text, 1000)
        assert _paths(chunks) == [("A",), ("A",), ("A",)]
        assert _slices(text, chunks) == ["# A", "##\n\nx", "## ###\n\ny"]

    def test_duplicate_sibling_headings_stay_distinct_sections(self) -> None:
        text = "## Notes\n\na\n\n## Notes\n\nb"
        chunks = tors.chunk_markdown(text, 1000)
        assert _paths(chunks) == [("Notes",), ("Notes",)]
        assert _slices(text, chunks) == ["## Notes\n\na", "## Notes\n\nb"]

    def test_heading_only_sections_emit_heading_chunks(self) -> None:
        text = "# A\n## B\nBody\n\n# Empty"
        chunks = tors.chunk_markdown(text, 1000)
        assert _slices(text, chunks) == ["# A", "## B\nBody", "# Empty"]
        assert _paths(chunks) == [("A",), ("A", "B"), ("Empty",)]

    def test_raw_inline_markup_is_preserved_verbatim(self) -> None:
        text = "# *Emphasis* and `code` &amp;\n\nbody"
        chunks = tors.chunk_markdown(text, 1000)
        assert chunks[0]["section_path"] == ("*Emphasis* and `code` &amp;",)
        assert _slices(text, chunks) == [text]

    def test_closing_hash_runs_follow_commonmark_escapes(self) -> None:
        text = (
            "## closed ##\n\n"
            "# foo \\#\n\n"
            "# foo \\###\n\n"
            "# foo \\\\###\n\n"
            "# foo#\n"
        )
        chunks = tors.chunk_markdown(text, 1000)
        assert _paths(chunks) == [
            ("closed",),
            ("foo \\#",),
            ("foo \\###",),
            ("foo \\\\###",),
            ("foo#",),
        ]

    def test_heading_marker_mid_prose_still_starts_a_section(self) -> None:
        text = "body\n# Heading\nmore body"
        chunks = tors.chunk_markdown(text, 1000)
        assert _slices(text, chunks) == ["body", "# Heading\nmore body"]
        assert _paths(chunks) == [(), ("Heading",)]

    def test_non_heading_hash_lines_are_ordinary_prose(self) -> None:
        text = "####### seven\n    # four spaces\n> # quoted\n- # listed\n#no space"
        chunks = tors.chunk_markdown(text, 1000)
        assert len(chunks) == 1
        assert chunks[0]["section_path"] == ()
        assert _slices(text, chunks) == [text]

    def test_heading_rides_with_its_opening_prose(self) -> None:
        text = "# Heading\nalpha beta gamma delta"
        chunks = tors.chunk_markdown(text, 20)
        assert _slices(text, chunks) == ["# Heading\nalpha beta", " gamma delta"]
        assert _paths(chunks) == [("Heading",), ("Heading",)]

    def test_heading_flushes_when_no_opening_word_prefix_fits(self) -> None:
        text = "# H\nabcdefgh"
        chunks = tors.chunk_markdown(text, 5)
        assert _slices(text, chunks) == ["# H", "abcde", "fgh"]
        assert _paths(chunks) == [("H",), ("H",), ("H",)]


# ---------------------------------------------------------------------------
# Atomic fenced code blocks and GFM pipe tables
# ---------------------------------------------------------------------------


FENCE = "```python\ndef f():\n    return 1\n```"
NESTED_FENCE = "````markdown\n```\ninner\n```\n````"
TILDE_FENCE = "~~~rust\nfn main() {}\n~~~"
TABLE = "| left | center | right |\n| :--- | :---: | ---: |\n| a \\| b | c | d |"


class TestAtomicBlocks:
    def test_fenced_code_blocks_and_tables_stay_whole(self) -> None:
        text = f"intro\n\n{FENCE}\n\n{TABLE}\n\noutro"
        chunks = tors.chunk_markdown(text, 20)
        _assert_well_formed(text, chunks)
        pieces = _slices(text, chunks)
        assert FENCE in pieces
        assert TABLE in pieces

    def test_fence_shapes_are_all_atomic(self) -> None:
        for fence in [NESTED_FENCE, TILDE_FENCE]:
            text = f"before\n\n{fence}\n\nafter"
            chunks = tors.chunk_markdown(text, 20)
            _assert_well_formed(text, chunks)
            pieces = _slices(text, chunks)
            assert fence in pieces, f"the fence was split: {pieces!r}"

    def test_unclosed_fence_runs_to_the_end_as_one_block(self) -> None:
        text = "intro\n\n```python\ndef broken(:\n    pass"
        chunks = tors.chunk_markdown(text, 12)
        assert _slices(text, chunks) == ["intro", "```python\ndef broken(:\n    pass"]

    def test_oversized_fence_and_table_go_out_alone(self) -> None:
        table = "| a | b |\n| - | - |\n| one | two |\n| three | four |"
        for block in [FENCE, table]:
            text = f"before\n\n{block}\n\nafter"
            chunks = tors.chunk_markdown(text, 10)
            _assert_well_formed(text, chunks)
            pieces = _slices(text, chunks)
            assert block in pieces, f"the oversized block was cut: {pieces!r}"
            assert len(chunks) >= 3

    def test_table_alignment_and_escaped_pipes_stay_whole(self) -> None:
        text = f"intro\n\n{TABLE}\n\noutro"
        chunks = tors.chunk_markdown(text, 20)
        _assert_well_formed(text, chunks)
        assert TABLE in _slices(text, chunks)

    def test_even_backslashes_do_not_escape_a_table_pipe(self) -> None:
        table = "| a \\\\| b | c |\n| --- | --- | --- |\n| 1 | 2 | 3 |"
        chunks = tors.chunk_markdown(table, 8)

        _assert_well_formed(table, chunks)
        assert _slices(table, chunks) == [table]

    def test_column_mismatch_table_falls_back_to_prose(self) -> None:
        mismatch = "| a | b |\n| --- |\n| 1 | 2 |"
        valid = "| a | b |\n| --- | --- |\n| 1 | 2 |"

        mismatch_chunks = tors.chunk_markdown(mismatch, 8)
        _assert_well_formed(mismatch, mismatch_chunks)
        assert len(mismatch_chunks) > 1
        assert all(len(text) <= 8 for text in _slices(mismatch, mismatch_chunks))

        valid_chunks = tors.chunk_markdown(valid, 8)
        assert _slices(valid, valid_chunks) == [valid]

    def test_table_body_terminates_at_blank_line_heading_or_fence(self) -> None:
        table = "| a | b |\n| --- | :-: |\n| 1 | 2 |"
        cases = [
            (f"{table}\n\nprose", [table, "prose"], [(), ()]),
            (f"{table}\n# Next\n\nbody", [table, "# Next\n\nbody"], [(), ("Next",)]),
            (
                f"{table}\n```\ncode\n```",
                [table, "```\ncode\n```"],
                [(), ()],
            ),
        ]
        for text, expected_slices, expected_paths in cases:
            chunks = tors.chunk_markdown(text, len(table))
            assert _slices(text, chunks) == expected_slices
            assert _paths(chunks) == expected_paths

    @pytest.mark.parametrize("block", [FENCE, NESTED_FENCE, TILDE_FENCE, TABLE])
    def test_atomic_blocks_are_never_partially_intersected(self, block: str) -> None:
        text = f"intro words\n\n{block}\n\nclosing words"
        block_start = text.index(block)
        block_end = block_start + len(block)
        for max_chars in range(1, len(block) + 12):
            for overlap in (0, min(3, max_chars - 1)):
                chunks = tors.chunk_markdown(text, max_chars, overlap=overlap)
                _assert_well_formed(text, chunks)
                for chunk in chunks:
                    start = chunk["start"]
                    end = chunk["end"]
                    if start < block_end and end > block_start:
                        assert start <= block_start and end >= block_end, (
                            f"{block!r} was cut at ({start}, {end}) for "
                            f"max_chars={max_chars}, overlap={overlap}"
                        )


# ---------------------------------------------------------------------------
# Prose splitting, grapheme preservation, and separators
# ---------------------------------------------------------------------------


class TestProseSplitting:
    def test_sentence_boundaries_win_over_word_boundaries(self) -> None:
        text = "A. B. C. D"
        chunks = tors.chunk_markdown(text, 8)
        assert _slices(text, chunks) == ["A. B. ", "C. D"]

    def test_word_boundaries_are_the_fallback(self) -> None:
        text = "alpha beta gamma delta"
        chunks = tors.chunk_markdown(text, 12)
        assert _slices(text, chunks) == ["alpha beta ", "gamma delta"]
        assert all(len(piece) <= 12 for piece in _slices(text, chunks))

    def test_oversized_words_keep_grapheme_clusters_whole(self) -> None:
        family = "👨\u200d👩\u200d👧\u200d👦"
        text = family * 2
        chunks = tors.chunk_markdown(text, 1)
        assert _slices(text, chunks) == [family, family]
        combining = "e\u0301" * 3
        chunks = tors.chunk_markdown(combining, 1)
        _assert_well_formed(combining, chunks)
        assert all(piece == "e\u0301" for piece in _slices(combining, chunks))

    def test_word_cuts_never_split_a_combining_grapheme_cluster(self) -> None:
        text = "0\u0e33"
        assert _slices(text, tors.chunk_markdown(text, 1)) == [text]

    def test_crlf_grapheme_stays_whole_at_budget_one(self) -> None:
        text = "a\r\nb"
        chunks = tors.chunk_markdown(text, 1)

        _assert_well_formed(text, chunks)
        assert _slices(text, chunks) == ["a", "\r\n", "b"]

    def test_oversized_headings_still_advance(self) -> None:
        for text, max_chars in [
            ("# Heading", 1),
            ("# Supercalifragilisticexpialidocious", 8),
            ("## ###", 2),
            ("###### tight", 3),
        ]:
            chunks = tors.chunk_markdown(text, max_chars)
            _assert_well_formed(text, chunks)
            assert chunks

    def test_a_budget_of_one_advances_through_every_shape(self) -> None:
        for text in [
            "# A\n\nbody text here",
            "```\ncode\n```",
            "| a | b |\n| - | - |\n| 1 | 2 |",
            "👨\u200d👩\u200d👧\u200d👦 mixed 👨\u200d👩\u200d👧\u200d👦",
            "é😀中",
        ]:
            chunks = tors.chunk_markdown(text, 1)
            _assert_well_formed(text, chunks)
            assert chunks

    def test_crlf_and_lone_cr_documents_chunk_by_line_ending(self) -> None:
        for text in [
            "# T\r\n\r\nbody one\r\n\r\nbody two",
            "# T\r\rbody one\r\rbody two",
        ]:
            chunks = tors.chunk_markdown(text, 1000)
            _assert_well_formed(text, chunks)
            assert len(chunks) == 1
            assert chunks[0]["section_path"] == ("T",)
            assert _slices(text, chunks) == [text]

    def test_outer_blank_separators_are_trimmed_and_inner_ones_kept(self) -> None:
        text = "one\n\n\n\ntwo\n\n# Heading\n\n\n\nbody\n\n\n"
        chunks = tors.chunk_markdown(text, 1000)
        _assert_well_formed(text, chunks)
        for piece in _slices(text, chunks):
            assert piece == piece.strip()
        assert _slices("one\n\n\n\ntwo", tors.chunk_markdown("one\n\n\n\ntwo", 1000)) == [
            "one\n\n\n\ntwo"
        ]


# ---------------------------------------------------------------------------
# Section-bounded overlap
# ---------------------------------------------------------------------------


class TestOverlap:
    def test_overlap_repeats_word_aligned_context_inside_a_section(self) -> None:
        text = "alpha beta gamma delta epsilon zeta eta theta"
        chunks = tors.chunk_markdown(text, 18, overlap=6)
        _assert_well_formed(text, chunks)
        pieces = _slices(text, chunks)
        assert len(pieces) > 1
        for previous, current in zip(pieces, pieces[1:], strict=False):
            first_word = current.lstrip().split(" ", 1)[0]
            assert first_word in previous

    def test_overlap_uses_the_previous_chunks_full_trailing_prose(self) -> None:
        text = "aaa bbb ccc ddd eee fff"
        pieces = _slices(text, tors.chunk_markdown(text, 10, overlap=7))
        assert pieces[:3] == ["aaa bbb ", " bbb ccc ", " ccc ddd "]

    def test_overlap_never_crosses_a_section_boundary(self) -> None:
        text = "# One\nalpha beta gamma delta epsilon\n\n# Two\nalpha beta gamma delta epsilon"
        second_heading = text.index("# Two")
        chunks = tors.chunk_markdown(text, 16, overlap=10)
        _assert_well_formed(text, chunks)
        assert len(chunks) > 2
        for chunk in chunks:
            piece = text[chunk["start"] : chunk["end"]]
            if chunk["section_path"] == ("One",):
                assert chunk["end"] <= second_heading, piece
            else:
                assert chunk["section_path"] == ("Two",)
                assert chunk["start"] >= second_heading, piece

    def test_overlap_never_crosses_duplicate_sibling_headings(self) -> None:
        text = "## Notes\n\nalpha beta gamma delta\n\n## Notes\n\nepsilon zeta eta theta"
        second_heading = text.rindex("## Notes")
        chunks = tors.chunk_markdown(text, 12, overlap=8)
        _assert_well_formed(text, chunks)
        assert any(chunk["end"] <= second_heading for chunk in chunks)
        assert any(chunk["start"] >= second_heading for chunk in chunks)
        assert all(
            chunk["end"] <= second_heading or chunk["start"] >= second_heading for chunk in chunks
        )

    def test_overlap_never_duplicates_an_atomic_block(self) -> None:
        fence = "```\ncode line\n```"
        text = f"alpha beta gamma\n\n{fence}\n\ndelta epsilon zeta"
        fence_start = text.index(fence)
        fence_end = fence_start + len(fence)
        chunks = tors.chunk_markdown(text, 16, overlap=8)
        _assert_well_formed(text, chunks)
        occurrences = _slices(text, chunks).count(fence)
        assert occurrences == 1
        for previous, current in zip(chunks, chunks[1:], strict=False):
            if current["start"] < previous["end"]:
                overlap_start = current["start"]
                overlap_end = previous["end"]
                assert overlap_end <= fence_start or overlap_start >= fence_end

    def test_overlap_never_repeats_a_heading_line(self) -> None:
        text = "# alpha beta gamma\ndelta epsilon zeta omega"
        heading_end = len("# alpha beta gamma")
        chunks = tors.chunk_markdown(text, 18, overlap=12)
        _assert_well_formed(text, chunks)
        assert chunks[0]["end"] == heading_end
        assert [(chunk["start"], chunk["end"]) for chunk in chunks] == [
            (0, 18),
            (19, 37),
            (25, 43),
        ]
        for chunk in chunks[1:]:
            assert chunk["start"] >= heading_end

    def test_overlap_declines_when_multi_codepoint_grapheme_would_exceed_budget(self) -> None:
        combining = "a bbb e\u0301"
        chunks = tors.chunk_markdown(combining, 6, overlap=5)
        _assert_well_formed(combining, chunks)
        assert _slices(combining, chunks) == ["a bbb ", "e\u0301"]
        assert all(len(piece) <= 6 for piece in _slices(combining, chunks))

        crlf = "a bbb \r\nc"
        crlf_chunks = tors.chunk_markdown(crlf, 6, overlap=5)
        _assert_well_formed(crlf, crlf_chunks)
        assert all(len(piece) <= 6 for piece in _slices(crlf, crlf_chunks))

        family = "👨\u200d👩\u200d👧\u200d👦"
        oversized_zwj = f"a bbb {family}"
        zwj_chunks = tors.chunk_markdown(oversized_zwj, 6, overlap=5)
        _assert_well_formed(oversized_zwj, zwj_chunks)
        assert _slices(oversized_zwj, zwj_chunks) == ["a bbb ", family]

        fitting_zwj = f"a bbbbb {family}"
        fitting_chunks = tors.chunk_markdown(fitting_zwj, 8, overlap=7)
        _assert_well_formed(fitting_zwj, fitting_chunks)
        assert _slices(fitting_zwj, fitting_chunks) == ["a bbbbb ", family]
        assert all(len(piece) <= 8 for piece in _slices(fitting_zwj, fitting_chunks))

    def test_maximum_overlap_makes_strict_forward_progress(self) -> None:
        text = "aaaa bbb ccc ddd"
        max_chars = 9
        chunks = tors.chunk_markdown(text, max_chars, overlap=max_chars - 1)
        _assert_well_formed(text, chunks)
        assert _slices(text, chunks)[:2] == ["aaaa bbb ", " bbb ccc "]
        assert all(len(piece) <= max_chars for piece in _slices(text, chunks))
        assert len(chunks) <= len(text)

    def test_maximum_overlap_respects_codepoint_budgets_with_multibyte_text(self) -> None:
        text = "é😀中 alpha βγδ εζη 漢字テスト"
        max_chars = 7
        chunks = tors.chunk_markdown(text, max_chars, overlap=max_chars - 1)
        _assert_well_formed(text, chunks)
        assert len(chunks) > 1
        assert all(len(piece) <= max_chars for piece in _slices(text, chunks))

    def test_wide_separator_run_never_pushes_a_chunk_past_budget(self) -> None:
        text = "aaa bbb cc" + "\n" * 12 + "next words here"
        chunks = tors.chunk_markdown(text, 10, overlap=3)
        _assert_well_formed(text, chunks)
        assert all(len(piece) <= 10 for piece in _slices(text, chunks))

    def test_overlap_declines_when_previous_chunk_is_shorter_than_overlap(self) -> None:
        text = "# H\n\nabcd\n\nefgh"
        chunks = tors.chunk_markdown(text, 4, overlap=3)
        _assert_well_formed(text, chunks)
        assert _slices(text, chunks) == ["# H", "abcd", "efgh"]

    def test_overlap_declines_after_an_oversized_predecessor(self) -> None:
        fence = "```\nfirst line\nsecond line\n```"
        text = f"alpha beta\n\n{fence}\n\ngamma delta epsilon"
        chunks = tors.chunk_markdown(text, 10, overlap=9)
        _assert_well_formed(text, chunks)
        fence_index = next(
            index
            for index, chunk in enumerate(chunks)
            if text[chunk["start"] : chunk["end"]] == fence
        )
        next_piece = text[chunks[fence_index + 1]["start"] : chunks[fence_index + 1]["end"]]
        assert next_piece.startswith("gamma ")


# ---------------------------------------------------------------------------
# Unicode codepoint offsets and verbatim slices
# ---------------------------------------------------------------------------


class TestVerbatimUnicodeOffsets:
    def test_offsets_are_python_codepoint_indices(self) -> None:
        text = "# Séction 😀\n\nVoilà le contenu: é😀中."
        chunks = tors.chunk_markdown(text, 12)
        _assert_well_formed(text, chunks)
        assert chunks[0]["section_path"] == ("Séction 😀",)
        assert _slices(text, chunks)[0] == "# Séction 😀"
        first = chunks[0]
        piece = text[first["start"] : first["end"]]
        assert len(piece) == first["end"] - first["start"]
        assert len(piece.encode("utf-8")) > first["end"] - first["start"]


# ---------------------------------------------------------------------------
# Property-based contract pin
# ---------------------------------------------------------------------------

_DOCUMENT_PARTS = [
    "plain prose here",
    "sentence one. sentence two!",
    "# Heading",
    "### Deep heading",
    "## ###",
    "```\ncode\n```",
    "~~~rust\nfn main() {}\n~~~",
    "| a | b |\n| - | - |\n| 1 | 2 |",
    "é😀中 漢字",
    "👨\u200d👩\u200d👧\u200d👦 emoji",
    "> quoted ```\n> not a fence",
    "   indented prose",
    "- list item # not a heading",
]
_JOINS = ["\n", "\n\n", "\n\n\n", "\r\n", "\r"]


@st.composite
def _markdown_documents(draw: st.DrawFn) -> str:
    parts = draw(st.lists(st.sampled_from(_DOCUMENT_PARTS), min_size=1, max_size=8))
    joins = draw(
        st.lists(
            st.sampled_from(_JOINS),
            min_size=len(parts) - 1,
            max_size=len(parts) - 1,
        )
    )
    document = parts[0]
    for part, join in zip(parts[1:], joins, strict=True):
        document += join + part
    return document


class TestPropertyContract:
    @given(
        text=_markdown_documents(),
        max_chars=st.integers(min_value=1, max_value=20),
        data=st.data(),
    )
    @settings(max_examples=150)
    def test_generated_markdown_documents_keep_every_invariant(
        self, text: str, max_chars: int, data: st.DataObject
    ) -> None:
        overlap = data.draw(st.integers(min_value=0, max_value=max_chars - 1))
        chunks = tors.chunk_markdown(text, max_chars, overlap=overlap)
        _assert_well_formed(text, chunks)
        assert chunks
        assert len(chunks) <= len(text)
        if overlap == 0:
            covered = "".join(_slices(text, chunks))
            covered_non_whitespace = "".join(ch for ch in covered if not ch.isspace())
            expected = "".join(ch for ch in text if not ch.isspace())
            assert covered_non_whitespace == expected
        # Spans may overlap, but only ASCII blank-line separators may be dropped.
        leading = text[: chunks[0]["start"]]
        assert not leading.strip(" \t\r\n")
        for previous, current in zip(chunks, chunks[1:], strict=False):
            if current["start"] > previous["end"]:
                gap = text[previous["end"] : current["start"]]
                assert not gap.strip(" \t\r\n")
        trailing = text[chunks[-1]["end"] :]
        assert not trailing.strip(" \t\r\n")

    @given(
        text=st.text(alphabet="abé😀 .\n#", max_size=40),
        max_chars=st.integers(min_value=1, max_value=10),
        data=st.data(),
    )
    @settings(max_examples=100)
    def test_generated_prose_and_headings_stay_inside_the_budget(
        self, text: str, max_chars: int, data: st.DataObject
    ) -> None:
        overlap = data.draw(st.integers(min_value=0, max_value=max_chars - 1))
        chunks = tors.chunk_markdown(text, max_chars, overlap=overlap)
        _assert_well_formed(text, chunks)
        # The small alphabet cannot produce fences or tables, so every chunk
        # is prose or a heading line and stays within the codepoint budget.
        assert all(len(piece) <= max_chars for piece in _slices(text, chunks))

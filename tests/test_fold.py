"""Contract gate for the evasion-resistant folding surface:
``tors.has_visible_ink``, ``tors.strip_invisible``, ``tors.fold_with_offsets``,
``tors.FoldedText``, and ``tors.unfold_spans``.

What this gate pins:

- every mode's table, exactly: ``minimal`` is the eight codepoints (and their
  range neighbours are untouched), ``default_ignorable`` is the 17 Unicode
  16.0.0 Default_Ignorable_Code_Point ranges, ``renderless`` is the
  non-printable set plus those DI ranges plus the blank-width fillers and
  combining joiners that UCD calls printable (C0/C1 controls stripped, ASCII
  space kept), ``ascii_printable`` keeps only ``0x20..=0x7E``,
  ``nfkc_invisible`` drops ``minimal`` then applies per-scalar NFKC with the
  ideographic full stop optionally folded to ``.``,
  ``nfkc_default_ignorable`` drops the DI ranges (and any DI expansion
  product) before the same per-scalar NFKC while keeping ASCII whitespace
  and other non-DI controls, and ``nfkc_renderless`` drops ``renderless``'s
  whole set plus literal ``U+FFFD`` before the same per-scalar NFKC,
  folding the Turkish dotted/dotless I to ``i`` as well.
- ``renderless``'s printable half differentially against CPython's
  ``str.isprintable()`` across the BMP and astral samples: the crate's table
  is pinned at Unicode 16.0.0, so on an interpreter at that UCD the agreement
  is exact, and on a newer interpreter the only permitted disagreement is the
  append-only one (a scalar the newer UCD assigned reads printable there and
  unassigned in the pinned table).
- ``has_visible_ink`` against every pinned oracle.
- the offset map: each output character's source index, expansions collapsing
  back to their one source character, and ``unfold_spans`` mapping tuples and
  dicts (extra keys preserved) back to the original string, refusing empty and
  out-of-bounds spans, and passing through when the fold is the identity.
- the expansion-bomb defence: ``max_chars`` refuses at the cap before the
  pure-ASCII fast path returns and inside the per-scalar NFKC expansion loop.
- the boundary contracts: mode validation, ``fold_fullstop`` defaulting and
  refusal on the non-NFKC modes, ``Cow``-identity ``strip_invisible``, the
  frozen ``FoldedText``, and lone-surrogate totality: a Python ``str`` holding
  lone surrogates (legal, but not UTF-8-encodable) is neutralized 1:1 to
  ``U+FFFD`` at the FFI boundary and classified non-printable, matching the
  original string's own classification (a lone surrogate's
  ``str.isprintable()`` is ``False``; a literal ``U+FFFD`` stays printable in
  ``renderless``, ``nfkc_invisible``, ``has_visible_ink``, and
  ``strip_invisible``, while ``nfkc_renderless`` drops literal ``U+FFFD``
  intentionally as part of its evasion fold; ``nfkc_default_ignorable``
  keeps literal ``U+FFFD`` like ``renderless`` does).
"""

from __future__ import annotations

import unicodedata

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import tors

# The eight `minimal`-mode codepoints, spelled out rather than derived from
# the implementation under test.
MINIMAL = ["\u00ad", "\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\u2060", "\ufeff"]

# The 17 Unicode 16.0.0 Default_Ignorable_Code_Point ranges.
DEFAULT_IGNORABLE_RANGES = [
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
]

# The blank-width fillers; the first four (Hangul fillers) are already
# Default Ignorable, the last four are printable-but-blank.
BLANK_FILLERS = [0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800, 0x16FE4, 0x13441, 0x13442]

# The combining joiners UCD marks as printable but which render nothing.
NON_DI_JOINERS = [0x2D7F, 0x1107F, 0x113D0, 0x11A47, 0x11A99, 0x11F42, 0x1BC9D]

# Everything `renderless` strips beyond printability: needed by the
# differential, because those scalars are stripped whatever CPython says.
STRIPPED_BEYOND_PRINTABILITY = frozenset(
    [cp for start, end in DEFAULT_IGNORABLE_RANGES for cp in range(start, end + 1)]
    + BLANK_FILLERS
    + NON_DI_JOINERS
)

# The UCD of `src/fold_table.rs`'s pinned printable-scalar table (tors's own
# Unicode 16.0.0 table, matching CPython 3.14's `str.isprintable()` — distinct
# from `unicode-normalization` 0.1.25, whose NFKC tables are UCD 17.0.0 and
# pinned by the Rust test `normalization_tables_are_pinned_at_ucd_17_0_0`).
TORS_UCD = (16, 0)


def interpreter_ucd() -> tuple[int, ...]:
    return tuple(int(part) for part in unicodedata.unidata_version.split("."))


def renderless_strips(ch: str) -> bool:
    return tors.strip_invisible(ch, mode="renderless") == ""


class TestMinimalMode:
    def test_strips_exactly_the_eight_codepoints(self) -> None:
        for ch in MINIMAL:
            assert tors.strip_invisible(ch, mode="minimal") == "", hex(ord(ch))

    def test_range_neighbours_and_other_invisibles_are_kept(self) -> None:
        # The scalars on both sides of every minimal-mode range boundary pass
        # through untouched, as does other invisible-looking material this
        # mode deliberately does not own.
        for ch in ["\u00ac", "\u00ae", "\u200a", "\u2010", "\u205f", "\u2061", "\ufefe", "\uff00"]:
            assert tors.strip_invisible(ch, mode="minimal") == ch, hex(ord(ch))

    def test_a_mixed_text_loses_only_the_eight(self) -> None:
        text = "a\t\u0007\u0301\u3000\U0001f600\u115f"
        assert tors.strip_invisible(text, mode="minimal") == text

    def test_folding_is_the_same_rewrite_with_offsets(self) -> None:
        text = "a\u200bb\u200bc\ufeff"
        folded = tors.fold_with_offsets(text, mode="minimal")
        assert folded.text == "abc"
        assert folded.origins == [0, 2, 4]
        assert folded.original == text


class TestDefaultIgnorableMode:
    def test_every_codepoint_of_every_range_is_stripped(self) -> None:
        for start, end in DEFAULT_IGNORABLE_RANGES:
            for cp in range(start, end + 1):
                assert tors.strip_invisible(chr(cp), mode="default_ignorable") == "", hex(cp)

    def test_non_default_ignorable_material_is_kept(self) -> None:
        kept = (
            "a"
            + "".join(chr(cp) for cp in [0x2800, 0x16FE4, 0x13441, 0x13442])
            + "".join(chr(cp) for cp in NON_DI_JOINERS)
            + "\U0001f600\u3000\u0301\t"
        )
        assert tors.strip_invisible(kept, mode="default_ignorable") == kept

    def test_folding_reports_the_sources_of_the_kept_scalars(self) -> None:
        folded = tors.fold_with_offsets("a\u00ad\u034fb", mode="default_ignorable")
        assert folded.text == "ab"
        assert folded.origins == [0, 3]


class TestRenderlessPrintabilityDifferential:
    """`renderless`'s printable half against CPython's ``str.isprintable()``.

    The sampled universe is the whole BMP (minus the surrogate range, whose
    Python-string behaviour ``TestLoneSurrogates`` owns) plus a strided astral
    sweep, so every table range edge
    and a broad astral sample are compared. Scalars in
    ``STRIPPED_BEYOND_PRINTABILITY`` are excluded: ``renderless`` strips them
    regardless of printability, and the mode tests pin them directly.
    """

    @staticmethod
    def samples() -> list[int]:
        bmp = [cp for cp in range(0x10000) if not 0xD800 <= cp <= 0xDFFF]
        astral = list(range(0x10000, 0x110000, 16))
        return bmp + astral

    def test_disagreements_are_only_ucd_version_assignments(self) -> None:
        disagreements = []
        for cp in self.samples():
            if cp in STRIPPED_BEYOND_PRINTABILITY:
                continue
            ch = chr(cp)
            printable_here = not renderless_strips(ch)
            if printable_here != ch.isprintable():
                disagreements.append((cp, ch.isprintable(), printable_here))
        ucd = interpreter_ucd()[:2]
        if ucd == TORS_UCD:
            assert not disagreements, disagreements[:10]
            return
        newer = ucd > TORS_UCD
        if newer:
            # A newer interpreter's UCD has assigned scalars the pinned
            # 16.0.0 table still reports unassigned: the interpreter calls
            # them printable, the table strips them. That is the only
            # direction permitted. (An already-assigned scalar's category
            # moving would be a different class of drift, and the
            # assignment check below refuses to explain it.)
            unexpected = [(cp, p, h) for cp, p, h in disagreements if not p or h]
        else:
            # An older interpreter's UCD has not yet assigned scalars the
            # pinned table knows: the table keeps them, the interpreter calls
            # them unassigned. The mirrored single direction.
            unexpected = [(cp, p, h) for cp, p, h in disagreements if p or not h]
        assert not unexpected, unexpected[:10]
        # Every disagreement is a scalar one database does not know at all
        # (`Cn`): assigned in the newer UCD and still unassigned in the older
        # one — an assignment added between the two versions, never a
        # reassignment of a scalar both know.
        reassigned = [
            cp for cp, _, _ in disagreements if (unicodedata.category(chr(cp)) == "Cn") == newer
        ]
        assert not reassigned, reassigned[:10]
        # A sanity bound: the 16.0.0 <-> neighbouring-release drift is a few
        # thousand newly assigned scalars in one plane or the other, not a
        # mis-generated table (which would move far more, in both
        # directions).
        assert len(disagreements) <= 10_000, len(disagreements)


class TestRenderlessMode:
    def test_c0_c1_controls_and_del_are_stripped_while_space_is_kept(self) -> None:
        for cp in [*range(0x00, 0x20), 0x7F, *range(0x80, 0xA0)]:
            assert tors.strip_invisible(chr(cp), mode="renderless") == "", hex(cp)
        assert tors.strip_invisible(" ", mode="renderless") == " "
        assert tors.strip_invisible("a b", mode="renderless") == "a b"

    def test_default_ignorables_fillers_and_joiners_are_stripped(self) -> None:
        for cp in [0x3164, 0x2800, 0x200B, 0x034F]:
            assert tors.strip_invisible(chr(cp), mode="renderless") == "", hex(cp)
        for cp in BLANK_FILLERS + NON_DI_JOINERS:
            assert tors.strip_invisible(chr(cp), mode="renderless") == "", hex(cp)
        for start, end in DEFAULT_IGNORABLE_RANGES:
            for cp in (start, end):
                assert tors.strip_invisible(chr(cp), mode="renderless") == "", hex(cp)

    def test_printable_text_survives_unchanged(self) -> None:
        text = "caf\u00e9 \U0001f600 \u65e5\u672c\u8a9e"
        assert tors.strip_invisible(text, mode="renderless") == text

    def test_a_skeleton_keeps_only_visible_ink(self) -> None:
        text = "sk-\u200b1\u200c2\u200d3\ufeff \u2800"
        assert tors.strip_invisible(text, mode="renderless") == "sk-123 "


class TestAsciiPrintableMode:
    def test_keeps_exactly_the_ascii_graphic_range(self) -> None:
        every_ascii = "".join(chr(cp) for cp in range(0x80))
        expected = "".join(chr(cp) for cp in range(0x20, 0x7F))
        folded = tors.fold_with_offsets(every_ascii, mode="ascii_printable")
        assert folded.text == expected

    def test_drops_non_ascii_and_ascii_controls(self) -> None:
        assert (
            tors.fold_with_offsets("a\u00e9\u3000\U0001f600z", mode="ascii_printable").text == "az"
        )
        assert tors.fold_with_offsets("a\tb\nc", mode="ascii_printable").text == "abc"

    def test_the_cennan_pat_skeleton_shape(self) -> None:
        # A minted PAT with a zero-width or fullwidth splice: the skeleton is
        # the ASCII printable residue, which is what a downstream matcher
        # scans.
        token = "cn-12345\u200b6789012." + "b" * 43
        assert tors.fold_with_offsets(token, mode="ascii_printable").text == token.replace(
            "\u200b", ""
        )


class TestNfkcInvisibleMode:
    def test_compatibility_forms_fold_to_their_ascii_equivalents(self) -> None:
        assert tors.fold_with_offsets("\uff21\uff22\uff23", mode="nfkc_invisible").text == "ABC"
        assert tors.fold_with_offsets("a\u200bb\u00adc", mode="nfkc_invisible").text == "abc"
        # U+FDFA's NFKC expands to 18 scalars: the pinned expansion size.
        assert len(tors.fold_with_offsets("\ufdfa", mode="nfkc_invisible").text) == 18

    def test_ascii_scalars_inside_a_rewritten_input_fold_to_themselves(self) -> None:
        # A single compatibility form puts the whole text on the per-scalar
        # path: every printable ASCII scalar around it passes through
        # unchanged and keeps its own origin.
        folded = tors.fold_with_offsets("a\nb\uff21c", mode="nfkc_invisible")
        assert folded.text == "a\nbAc"
        assert folded.origins == [0, 1, 2, 3, 4]

    def test_normalization_is_per_scalar(self) -> None:
        # A combining mark does not recompose with the base that precedes it:
        # nfkc_invisible is a folding, not a normalization form.
        assert tors.fold_with_offsets("e\u0301", mode="nfkc_invisible").text == "e\u0301"

    def test_ideographic_full_stop_folds_by_default_and_false_keeps_it(self) -> None:
        assert tors.fold_with_offsets("\u3002", mode="nfkc_invisible").text == "."
        assert (
            tors.fold_with_offsets("\u3002", mode="nfkc_invisible", fold_fullstop=False).text
            == "\u3002"
        )
        folded = tors.fold_with_offsets("\u3002x", mode="nfkc_invisible")
        assert folded.text == ".x"
        assert folded.origins == [0, 1]

    def test_every_other_mode_defaults_fold_fullstop_off(self) -> None:
        for mode in ["renderless", "default_ignorable", "minimal"]:
            folded = tors.fold_with_offsets("\u3002", mode=mode)
            assert folded.text == "\u3002", mode
        # ascii_printable refuses the ideographic full stop outright (it is
        # outside 0x20..=0x7E) rather than folding it to the ASCII one.
        assert tors.fold_with_offsets("\u3002", mode="ascii_printable").text == ""

    def test_per_scalar_nfkc_matches_the_interpreter_on_the_stable_alphabet(self) -> None:
        """Differential sanity on a stable sample: Latin-1, Greek, Cyrillic,
        CJK compatibility, fullwidth forms, and the astral samples' well-known
        codepoints. Newly assigned scalars are excluded (their NFKC is the
        identity in both databases, which the ASCII/general tests already
        cover)."""
        stable = (
            list(range(0xA0, 0x250))
            + list(range(0x370, 0x400))
            + list(range(0x400, 0x460))
            + list(range(0x1E00, 0x1F00))
            + list(range(0xF900, 0xFB00))
            + list(range(0xFF00, 0xFFF0))
            + [0x1D400, 0x1D7CE, 0x1F100, 0x1FBF0]
        )
        for cp in stable:
            ch = chr(cp)
            if ch in MINIMAL:
                continue
            expected = unicodedata.normalize("NFKC", ch)
            assert (
                tors.fold_with_offsets(ch, mode="nfkc_invisible", fold_fullstop=False).text
                == expected
            ), hex(cp)


class TestNfkcDefaultIgnorableMode:
    def test_drops_all_default_ignorables_and_folds_nfkc_with_origins(self) -> None:
        for start, end in DEFAULT_IGNORABLE_RANGES:
            for cp in range(start, end + 1):
                assert tors.fold_with_offsets(chr(cp), mode="nfkc_default_ignorable").text == "", (
                    hex(cp)
                )
        card = tors.fold_with_offsets(
            "4111\u20631111\u20631111\u20631111", mode="nfkc_default_ignorable"
        )
        assert card.text == "4111111111111111"
        assert card.origins == [0, 1, 2, 3, 5, 6, 7, 8, 10, 11, 12, 13, 15, 16, 17, 18]
        assert (
            tors.fold_with_offsets(
                "a\u034fb\U000e0041c\u3164d\uffa0\uff25", mode="nfkc_default_ignorable"
            ).text
            == "abcdE"
        )
        diaeresis = tors.fold_with_offsets("a\u00a8b", mode="nfkc_default_ignorable")
        assert diaeresis.text == "a \u0308b"
        assert diaeresis.origins == [0, 1, 1, 2]
        assert len(tors.fold_with_offsets("\ufdfa", mode="nfkc_default_ignorable").text) == 18

    def test_preserves_whitespace_controls_replacement_non_di_fillers_and_turkish_i(self) -> None:
        multiline = "line one \t\r\nline two\x00\x07\x1b\x7f"
        fast = tors.fold_with_offsets(multiline, mode="nfkc_default_ignorable")
        assert fast.text is multiline
        assert fast.origins is None

        mixed = tors.fold_with_offsets("a\n\x00\uff21", mode="nfkc_default_ignorable")
        assert mixed.text == "a\n\x00A"
        assert mixed.origins == [0, 1, 2, 3]

        # U+FFF9 is the first non-DI scalar after the U+FFF0..=U+FFF8 range.
        for kept in (
            "a\x85b",
            "a\ufffdb",
            "a\u2800b",
            "a\ufff9b",
            "adm\u0130n",
            "adm\u0131n",
        ):
            folded = tors.fold_with_offsets(kept, mode="nfkc_default_ignorable")
            assert folded.text is kept, repr(kept)
            assert folded.origins is None, repr(kept)

        assert tors.fold_with_offsets("pass\u00a0word", mode="nfkc_default_ignorable").text == (
            "pass word"
        )

    def test_mixed_ucd_tables_produce_the_documented_mode_split(self) -> None:
        # U+A7F1 is non-DI and has a UCD 17.0.0 compatibility mapping to S,
        # but tors's own UCD 16.0.0 printability table still marks it Cn.
        ch = chr(0xA7F1)
        assert tors.fold_with_offsets(ch, mode="nfkc_invisible").text == "S"
        assert tors.fold_with_offsets(ch, mode="nfkc_default_ignorable").text == "S"
        assert tors.fold_with_offsets(ch, mode="nfkc_renderless").text == ""

    def test_fullstop_variants_fold_after_nfkc_and_opt_out_keeps_u3002(self) -> None:
        for ch in ("\u3002", "\ufe12", "\uff61"):
            folded = tors.fold_with_offsets(ch, mode="nfkc_default_ignorable")
            assert folded.text == ".", hex(ord(ch))
            assert folded.origins == [0]
            kept = tors.fold_with_offsets(ch, mode="nfkc_default_ignorable", fold_fullstop=False)
            assert kept.text == "\u3002", hex(ord(ch))
            if ch == "\u3002":
                assert kept.text is ch
                assert kept.origins is None
            else:
                assert kept.origins == [0]

    def test_max_chars_with_offsets_false_and_unfold_spans(self) -> None:
        with pytest.raises(ValueError, match=r"max_chars \(17\)"):
            tors.fold_with_offsets("\ufdfa", mode="nfkc_default_ignorable", max_chars=17)
        assert (
            len(tors.fold_with_offsets("\ufdfa", mode="nfkc_default_ignorable", max_chars=18).text)
            == 18
        )
        no_offsets = tors.fold_with_offsets(
            "a\u2063\uff22", mode="nfkc_default_ignorable", with_offsets=False
        )
        assert no_offsets.text == "aB"
        assert no_offsets.origins is None

        folded = tors.fold_with_offsets("4111\u20631111\n\uff21", mode="nfkc_default_ignorable")
        assert folded.text == "41111111\nA"
        assert tors.unfold_spans(folded, [(0, 8), (9, 10)]) == [(0, 9), (10, 11)]


class TestNfkcRenderlessMode:
    def test_drops_every_renderless_class_including_controls(self) -> None:
        for ch in [
            "\u3164",
            "\uffa0",
            "\u115f",
            "\u1160",  # Hangul fillers
            "\u2800",
            "\U00016fe4",
            "\U00013441",
            "\U00013442",  # blank fillers
            "\u200b",
            "\u00ad",
            "\u034f",  # minimal / DI
            "\u202e",
            "\u2066",  # bidi format controls
            "\x00",
            "\t",
            "\n",
            "\x7f",
            "\x85",  # C0 / DEL / C1
            "\u2028",
            "\u2029",  # Zl / Zp
        ]:
            assert tors.fold_with_offsets(ch, mode="nfkc_renderless").text == "", hex(ord(ch))
        assert tors.fold_with_offsets("a\u3164\u2800b\u200bc", mode="nfkc_renderless").text == "abc"

    def test_keeps_printable_nfkc_expansions_and_drops_non_printable_input(self) -> None:
        # `ﬁ` compatibility-decomposes to the printable "fi".
        assert tors.fold_with_offsets("\ufb01", mode="nfkc_renderless").text == "fi"
        # U+00A0 is renderless as an input scalar (a non-printable
        # separator), so it is dropped exactly as `renderless` drops it.
        assert tors.fold_with_offsets("pass\u00a0word", mode="nfkc_renderless").text == "password"

    def test_folds_the_turkish_i_outliers_and_case_lookalikes(self) -> None:
        assert tors.fold_with_offsets("\u0130", mode="nfkc_renderless").text == "i"
        assert tors.fold_with_offsets("\u0131", mode="nfkc_renderless").text == "i"
        assert tors.fold_with_offsets("\u212a", mode="nfkc_renderless").text == "K"
        assert tors.fold_with_offsets("\u017f", mode="nfkc_renderless").text == "s"
        assert tors.fold_with_offsets("\uff21\uff22\uff23", mode="nfkc_renderless").text == "ABC"
        assert tors.fold_with_offsets("adm\u0130n", mode="nfkc_renderless").text == "admin"
        assert tors.fold_with_offsets("adm\u0131n", mode="nfkc_renderless").text == "admin"
        # Only the outliers are case-folded: ordinary case survives.
        assert (
            tors.fold_with_offsets("Istanbul ISTANBUL", mode="nfkc_renderless").text
            == "Istanbul ISTANBUL"
        )

    def test_nfkc_invisible_leaves_the_turkish_i_and_filler_evasions_intact(self) -> None:
        # The reason the combined mode exists: nfkc_invisible alone leaves the
        # dotted/dotless I and renderless filler material in the folded text.
        assert tors.fold_with_offsets("adm\u0130n", mode="nfkc_invisible").text == "adm\u0130n"
        assert tors.fold_with_offsets("adm\u0131n", mode="nfkc_invisible").text == "adm\u0131n"
        filler = tors.fold_with_offsets("a\u3164b", mode="nfkc_invisible").text
        assert filler != "ab"
        assert tors.strip_invisible(filler, mode="renderless") == "ab"
        assert tors.fold_with_offsets("a\u3164b", mode="nfkc_renderless").text == "ab"

    def test_ideographic_full_stop_defaults_on_and_false_keeps_it(self) -> None:
        folded = tors.fold_with_offsets("\u3002x", mode="nfkc_renderless")
        assert folded.text == ".x"
        assert folded.origins == [0, 1]
        assert (
            tors.fold_with_offsets("\u3002", mode="nfkc_renderless", fold_fullstop=False).text
            == "\u3002"
        )

    def test_pure_ascii_printable_reuses_the_argument_and_controls_are_dropped(self) -> None:
        text = "plain ascii text"
        folded = tors.fold_with_offsets(text, mode="nfkc_renderless")
        assert folded.text is text
        assert folded.origins is None
        dropped = tors.fold_with_offsets("a\tb", mode="nfkc_renderless")
        assert dropped.text == "ab"
        assert dropped.origins == [0, 2]

    def test_ascii_scalars_inside_a_rewritten_input_fold_to_themselves(self) -> None:
        # `\n` and `\u3164` are dropped and `\uff21` is rewritten, so the text
        # takes the per-scalar path: the surviving ASCII scalars pass through
        # unchanged with their own origins.
        folded = tors.fold_with_offsets("a\nb\u3164\uff21c", mode="nfkc_renderless")
        assert folded.text == "abAc"
        assert folded.origins == [0, 2, 4, 5]

    def test_expansion_bomb_aborts_at_the_cap(self) -> None:
        with pytest.raises(ValueError, match="max_chars \\(17\\)"):
            tors.fold_with_offsets("\ufdfa", mode="nfkc_renderless", max_chars=17)
        assert (
            len(tors.fold_with_offsets("\ufdfa", mode="nfkc_renderless", max_chars=18).text) == 18
        )
        with pytest.raises(ValueError, match="max_chars \\(64\\)"):
            tors.fold_with_offsets("\ufdfa" * 50_000, mode="nfkc_renderless", max_chars=64)

    def test_origins_are_exact_and_round_trip_through_unfold_spans(self) -> None:
        text = "\ufdfa\u3164\u0130a\u3002"
        folded = tors.fold_with_offsets(text, mode="nfkc_renderless")
        assert len(folded.text) == 21
        assert folded.origins == [0] * 18 + [2, 3, 4]
        assert tors.unfold_spans(folded, [(0, 21)]) == [(0, 5)]
        # A sub-span inside the expansion and the ones after it map exactly.
        assert tors.unfold_spans(folded, [(0, 1), (18, 19), (19, 20), (20, 21)]) == [
            (0, 1),
            (2, 3),
            (3, 4),
            (4, 5),
        ]


class TestAssembledEvasionRoundTrip:
    """One untrusted line can carry every evasion class at once: an adjacent
    high+low surrogate pair (two Python characters, never one astral scalar),
    a lone surrogate, blank-width fillers, a bidi format control, both Turkish
    I spellings, and the ideographic full stop. ``nfkc_renderless`` folds that
    whole line in a single pass and keeps a 1:1 source index for every
    character it keeps, so a detector's folded spans walk back onto the
    argument exactly."""

    _SOURCE = (
        "\ud800\udc00"  # adjacent pair: two dropped Python characters
        "user adm\u0130n\u0131"  # Turkish dotted I and dotless I: both -> i
        "\u3164\u2800\u200b"  # Hangul filler, blank filler, ZWSP: all dropped
        " AKIA"
        "\u202e"  # bidi format control inside the split secret: dropped
        "IOSFODNN7EXAMPLE"
        "\u3002\ud800"  # ideographic full stop -> '.'; lone high surrogate dropped
    )
    # The only kept scalars whose folded spelling differs from the source.
    _REWRITES = {"\u0130": "i", "\u0131": "i", "\u3002": "."}

    def test_the_assembled_line_folds_with_exact_source_indices(self) -> None:
        folded = tors.fold_with_offsets(self._SOURCE, mode="nfkc_renderless")
        assert folded.original == self._SOURCE
        assert folded.text == "user admini AKIAIOSFODNN7EXAMPLE."
        # Each index is the argument character that produced the folded
        # character above it. Every surrogate character occupies exactly one
        # index (the adjacent pair is two of them), so nothing shifts after
        # them: 10 and 12 are the Turkish dotted and dotless I, 16 the space,
        # 21 the dropped bidi control, and 38 the ideographic full stop.
        assert folded.origins == [
            2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
            12, 16, 17, 18, 19, 20, 22, 23, 24, 25,
            26, 27, 28, 29, 30, 31, 32, 33, 34, 35,
            36, 37, 38,
        ]
        # The caller gets valid UTF-8 even though the argument is not.
        assert folded.text.encode("utf-8").decode("utf-8") == folded.text

    def test_every_folded_character_unfolds_onto_its_source_character(self) -> None:
        folded = tors.fold_with_offsets(self._SOURCE, mode="nfkc_renderless")
        assert folded.origins is not None
        spans = [(index, index + 1) for index in range(len(folded.text))]
        unfolded = tors.unfold_spans(folded, spans)
        assert len(unfolded) == len(folded.origins)
        for index, ((start, end), origin) in enumerate(zip(unfolded, folded.origins, strict=True)):
            assert (start, end) == (origin, origin + 1)
            kept = self._SOURCE[origin]
            assert folded.text[index] == self._REWRITES.get(kept, kept)
        # A whole-text span covers the first and last kept characters.
        assert tors.unfold_spans(folded, [(0, len(folded.text))]) == [(2, 39)]


class TestHasVisibleInk:
    @pytest.mark.parametrize("blank", ["", "   \t\r\n", "\u3164\u2800\u200b\u034f", "\u00a0"])
    def test_blank_text_has_no_visible_ink(self, blank: str) -> None:
        assert tors.has_visible_ink(blank) is False

    @pytest.mark.parametrize("ink", ["a", " \u3164my agent\u200b ", "\u65e5\u672c\u8a9e"])
    def test_visible_text_has_ink(self, ink: str) -> None:
        assert tors.has_visible_ink(ink) is True

    def test_agrees_with_the_renderless_complement_over_samples(self) -> None:
        for text in [
            ".",
            "\u00e9",
            "\U0001f600",
            "\u3000",  # ideographic space: whitespace, no ink
            "\u2028",  # line separator: whitespace, no ink
            "\u2801",  # braille with ink
            "a\u200b",
        ]:
            expected = bool(tors.strip_invisible(text, mode="renderless").strip())
            assert tors.has_visible_ink(text) is expected, repr(text)


class TestFoldOffsets:
    def test_each_output_character_maps_to_its_source(self) -> None:
        text = "a\u200bb\u200b\u2800c"
        folded = tors.fold_with_offsets(text, mode="renderless")
        assert folded.text == "abc"
        assert folded.origins == [0, 2, 5]

    def test_expansions_collapse_back_to_one_source_character(self) -> None:
        text = "\ufdfa\u200ba"
        folded = tors.fold_with_offsets(text, mode="nfkc_invisible")
        assert len(folded.text) == 19
        assert folded.origins is not None
        assert folded.origins[:18] == [0] * 18
        assert folded.origins[18] == 2

    def test_pure_ascii_fast_path_returns_the_argument_object(self) -> None:
        text = "plain ascii text"
        folded = tors.fold_with_offsets(text, mode="renderless")
        assert folded.text is text
        assert folded.original is text
        assert folded.origins is None

    def test_with_offsets_false_omits_the_map(self) -> None:
        folded = tors.fold_with_offsets("a\u200bb", mode="minimal", with_offsets=False)
        assert folded.text == "ab"
        assert folded.origins is None

    def test_unfold_passes_through_when_offsets_were_not_requested(self) -> None:
        # The public contract assigns pass-through semantics to every
        # origins=None fold, not only identity folds. Callers that need
        # source coordinates must therefore leave with_offsets enabled.
        folded = tors.fold_with_offsets("a\u200bSK", mode="minimal", with_offsets=False)
        assert folded.text == "aSK"
        assert folded.origins is None
        assert tors.unfold_spans(folded, [(1, 3)]) == [(1, 3)]

    def test_identity_folds_report_no_map(self) -> None:
        text = "caf\u00e9"
        folded = tors.fold_with_offsets(text, mode="minimal")
        assert folded.text is text
        assert folded.origins is None


class TestUnfoldSpans:
    def test_maps_tuples_back_to_the_original(self) -> None:
        text = "a\u200bSK-1234\u200bz"
        folded = tors.fold_with_offsets(text, mode="renderless")
        assert folded.text == "aSK-1234z"
        start = folded.text.index("SK")
        end = start + len("SK-1234")
        assert tors.unfold_spans(folded, [(start, end)]) == [(2, 9)]
        # The original slice really is the secret.
        assert text[2:9] == "SK-1234"

    def test_maps_dicts_and_preserves_extra_keys(self) -> None:
        text = "a\u200bsecret\u200bz"
        folded = tors.fold_with_offsets(text, mode="minimal")
        assert folded.text == "asecretz"
        span = {"start": 1, "end": 7, "type": "api_key", "rule": "prefix", "label": "key"}
        (mapped,) = tors.unfold_spans(folded, [span])
        assert mapped == {
            "start": 2,
            "end": 8,
            "type": "api_key",
            "rule": "prefix",
            "label": "key",
        }
        assert list(mapped) == ["start", "end", "type", "rule", "label"]
        assert text[2:8] == "secret"

    def test_passes_through_when_the_fold_is_the_identity(self) -> None:
        folded = tors.fold_with_offsets("plain ascii", mode="renderless")
        assert folded.origins is None
        assert tors.unfold_spans(folded, [(0, 5), (6, 11)]) == [(0, 5), (6, 11)]
        assert tors.unfold_spans(folded, [{"start": 0, "end": 5, "type": "x"}]) == [
            {"start": 0, "end": 5, "type": "x"}
        ]

    def test_accepts_any_iterable_of_spans(self) -> None:
        folded = tors.fold_with_offsets("a\u200bb", mode="minimal")
        assert tors.unfold_spans(folded, iter([(0, 1), (1, 2)])) == [(0, 1), (2, 3)]

    def test_rejects_empty_and_out_of_bounds_spans(self) -> None:
        folded = tors.fold_with_offsets("a\u200bbc", mode="minimal")
        assert folded.text == "abc"
        with pytest.raises(ValueError, match="non-empty"):
            tors.unfold_spans(folded, [(1, 1)])
        with pytest.raises(ValueError, match="non-empty"):
            tors.unfold_spans(folded, [(2, 1)])
        with pytest.raises(ValueError, match="out of bounds"):
            tors.unfold_spans(folded, [(0, 4)])
        with pytest.raises(ValueError, match="out of bounds"):
            tors.unfold_spans(folded, [(3, 4)])
        with pytest.raises(ValueError, match="non-negative"):
            tors.unfold_spans(folded, [(-1, 2)])
        with pytest.raises(ValueError, match="non-negative"):
            tors.unfold_spans(folded, [(0, -1)])

    def test_rejects_span_shapes_it_cannot_map(self) -> None:
        folded = tors.fold_with_offsets("a\u200bbc", mode="minimal")
        with pytest.raises(TypeError):
            tors.unfold_spans(folded, ["0-1"])
        with pytest.raises(TypeError):
            tors.unfold_spans(folded, [[0, 1]])
        with pytest.raises(TypeError):
            tors.unfold_spans(folded, [(0, 1, "extra")])
        with pytest.raises(TypeError):
            tors.unfold_spans(folded, [("0", 1)])
        with pytest.raises(ValueError, match="'start' and 'end'"):
            tors.unfold_spans(folded, [{"start": 0}])
        with pytest.raises(ValueError, match="'start' and 'end'"):
            tors.unfold_spans(folded, [{"end": 1}])


class TestFoldedTextIsFrozen:
    def test_attributes_are_read_only(self) -> None:
        folded = tors.fold_with_offsets("a\u200bb", mode="minimal")
        for attribute in ("original", "text", "origins"):
            with pytest.raises(AttributeError):
                setattr(folded, attribute, None)

    def test_it_cannot_be_constructed_from_python(self) -> None:
        with pytest.raises(TypeError):
            tors.FoldedText()  # type: ignore[call-arg]

    def test_mutating_an_origins_list_does_not_mutate_the_fold(self) -> None:
        folded = tors.fold_with_offsets("a\u200bb", mode="minimal")
        origins = folded.origins
        assert origins is not None
        origins.reverse()
        origins.append(99)

        assert folded.origins == [0, 2]
        assert tors.unfold_spans(folded, [(1, 2)]) == [(2, 3)]


class TestStripInvisibleIdentity:
    def test_clean_text_comes_back_as_the_same_object(self) -> None:
        text = "plain, caf\u00e9, \U0001f600"
        assert tors.strip_invisible(text) is text
        assert tors.strip_invisible(text, mode="minimal") is text

    def test_dirty_text_comes_back_as_a_fresh_string(self) -> None:
        text = "a\u200bb"
        assert tors.strip_invisible(text) is not text


class TestExpansionBombDefence:
    def test_max_chars_is_checked_before_the_ascii_fast_path_returns(self) -> None:
        assert tors.fold_with_offsets("abcdef", max_chars=6).text == "abcdef"
        with pytest.raises(ValueError, match="max_chars \\(5\\)"):
            tors.fold_with_offsets("abcdef", max_chars=5)

    def test_u_fdfa_expansion_aborts_at_the_cap(self) -> None:
        with pytest.raises(ValueError, match="max_chars \\(20\\)"):
            tors.fold_with_offsets("\ufdfa\ufdfa", max_chars=20)
        assert len(tors.fold_with_offsets("\ufdfa", max_chars=18).text) == 18
        with pytest.raises(ValueError, match="max_chars \\(17\\)"):
            tors.fold_with_offsets("\ufdfa", max_chars=17)

    def test_a_long_bomb_aborts_without_materializing_the_expansion(self) -> None:
        # 50,000 scalars would expand to 900,000 output characters; the cap
        # refuses at the 65th, inside the expansion loop.
        with pytest.raises(ValueError, match="max_chars \\(64\\)"):
            tors.fold_with_offsets("\ufdfa" * 50_000, max_chars=64)

    def test_max_chars_counts_output_characters_not_input_bytes(self) -> None:
        # Two invisible scalars are dropped, so the output fits a cap of 2
        # even though the input is four characters long.
        folded = tors.fold_with_offsets("a\u200b\u200bb", mode="minimal", max_chars=2)
        assert folded.text == "ab"
        with pytest.raises(ValueError, match="max_chars \\(0\\)"):
            tors.fold_with_offsets("a\u200bb", mode="minimal", max_chars=0)

    def test_the_cap_applies_without_offsets_too(self) -> None:
        with pytest.raises(ValueError, match="max_chars \\(2\\)"):
            tors.fold_with_offsets("abcd", with_offsets=False, max_chars=2)


class TestArgumentContracts:
    def test_strip_invisible_rejects_unknown_and_fold_only_modes(self) -> None:
        for mode in [
            "ascii_printable",
            "nfkc_invisible",
            "nfkc_default_ignorable",
            "nfkc_renderless",
            "",
            "RENDERLESS",
        ]:
            with pytest.raises(ValueError, match="mode must be one of"):
                tors.strip_invisible("a", mode=mode)  # type: ignore[arg-type]

    def test_fold_with_offsets_rejects_unknown_modes(self) -> None:
        with pytest.raises(ValueError, match="mode must be one of"):
            tors.fold_with_offsets("a", mode="nfkc")  # type: ignore[arg-type]
        for expected in ("nfkc_invisible", "nfkc_default_ignorable", "nfkc_renderless"):
            with pytest.raises(ValueError, match=expected):
                tors.fold_with_offsets("a", mode="nope")  # type: ignore[arg-type]

    def test_fold_fullstop_true_is_refused_on_the_non_nfkc_modes(self) -> None:
        for mode in ["renderless", "default_ignorable", "minimal", "ascii_printable"]:
            with pytest.raises(
                ValueError,
                match=(
                    "fold_fullstop=True requires mode='nfkc_invisible', "
                    "mode='nfkc_default_ignorable', or mode='nfkc_renderless'"
                ),
            ):
                tors.fold_with_offsets("a", mode=mode, fold_fullstop=True)

    def test_fold_fullstop_true_is_accepted_on_all_three_nfkc_modes(self) -> None:
        for mode in ("nfkc_invisible", "nfkc_default_ignorable", "nfkc_renderless"):
            assert tors.fold_with_offsets("\u3002", mode=mode, fold_fullstop=True).text == "."

    def test_negative_and_oversized_max_chars_raise_value_error(self) -> None:
        with pytest.raises(ValueError, match="max_chars"):
            tors.fold_with_offsets("abc", max_chars=-1)
        with pytest.raises(ValueError, match="max_chars"):
            tors.fold_with_offsets("abc", max_chars=2**100)
        with pytest.raises(TypeError):
            tors.fold_with_offsets("abc", max_chars=True)  # type: ignore[arg-type]

    def test_index_only_int_likes_work_for_fold_and_redactor_budgets(self) -> None:
        class IndexOnly:
            def __init__(self, value: int) -> None:
                self._value = value

            def __index__(self) -> int:
                return self._value

        class BoolIndex:
            def __index__(self) -> int:
                return True  # type: ignore[return-value]

        assert tors.fold_with_offsets("abcdef", max_chars=IndexOnly(6)).text == "abcdef"  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="max_chars"):
            tors.fold_with_offsets("abcdef", max_chars=IndexOnly(5))  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            tors.fold_with_offsets("abcdef", max_chars=BoolIndex())  # type: ignore[arg-type]

        redactor = tors.CompiledRedactor(
            [tors.Rule.prefix("sk", ["sk-"], min_tail=4)],
            max_spans=IndexOnly(1),  # type: ignore[arg-type]
        )
        assert redactor.scrub("sk-aaaa") == "***"
        with pytest.raises(ValueError, match="max_spans"):
            redactor.scrub("sk-aaaa sk-bbbb")
        assert redactor.scrub_folded("sk-aaaa", max_chars=IndexOnly(7)) == "***"  # type: ignore[arg-type]
        assert redactor.contains_folded("sk-aaaa", max_chars=IndexOnly(7)) is True  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="max_chars"):
            redactor.scrub_folded("sk-aaaa", max_chars=IndexOnly(3))  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            tors.CompiledRedactor([], max_spans=True)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            tors.CompiledRedactor([], max_spans=BoolIndex())  # type: ignore[arg-type]

    def test_unfold_spans_refuses_unbounded_iterators(self) -> None:
        import itertools

        folded = tors.fold_with_offsets("a\u200bb", mode="minimal")
        with pytest.raises(ValueError, match="too many items"):
            tors.unfold_spans(folded, itertools.repeat((0, 1)))


# A lone surrogate is a code point no UTF-8 view can encode; ``\ud800`` (high)
# and ``\udc00`` (low) are the two halves of the range.
_HIGH_SURROGATE = "\ud800"
_LOW_SURROGATE = "\udc00"


def _is_surrogate(ch: str) -> bool:
    return 0xD800 <= ord(ch) <= 0xDFFF


def _neutralized(text: str) -> str:
    """The independent 1:1 reference: one ``U+FFFD`` per lone surrogate, in
    place, so every other character keeps its index."""
    return "".join("\ufffd" if _is_surrogate(ch) else ch for ch in text)


# Printable ASCII plus lone surrogates: NFKC-stable scalars, so the only
# difference a fold can make is what the mask decides for a surrogate.
_ASCII_SURROGATE_TEXT = st.text(
    alphabet=st.one_of(
        st.characters(min_codepoint=0x20, max_codepoint=0x7E),
        st.characters(min_codepoint=0xD800, max_codepoint=0xDFFF),
    ),
    max_size=24,
)


class TestLoneSurrogates:
    """Lone surrogates are total input, not a refusal: the shared FFI boundary
    neutralizes each 1:1 and records its position so classification still
    matches the Python string."""

    def test_has_visible_ink_classifies_surrogates_as_invisible(self) -> None:
        assert tors.has_visible_ink(_HIGH_SURROGATE) is False
        assert tors.has_visible_ink(_LOW_SURROGATE) is False
        assert tors.has_visible_ink(_HIGH_SURROGATE + _LOW_SURROGATE) is False
        assert tors.has_visible_ink(f"  {_HIGH_SURROGATE}\t") is False
        assert tors.has_visible_ink(f"{_HIGH_SURROGATE}a") is True
        assert tors.has_visible_ink(f"{_LOW_SURROGATE}a") is True
        assert tors.has_visible_ink(f"a{_HIGH_SURROGATE}") is True

    def test_a_literal_replacement_character_stays_printable(self) -> None:
        # The neutralized scalar is printable; only the original surrogate
        # position was not, which is why the mask, not the replacement, decides.
        assert tors.has_visible_ink(f"\ufffd{_HIGH_SURROGATE}") is True
        assert tors.strip_invisible(f"\ufffd{_HIGH_SURROGATE}", mode="renderless") == "\ufffd"
        assert tors.strip_invisible(f"\ufffd{_HIGH_SURROGATE}", mode="minimal") == "\ufffd\ufffd"

    def test_strip_invisible_drops_or_neutralizes_by_mode(self) -> None:
        text = f"a{_HIGH_SURROGATE}b"
        assert tors.strip_invisible(text, mode="renderless") == "ab"
        for mode in ("minimal", "default_ignorable"):
            assert tors.strip_invisible(text, mode=mode) == "a\ufffdb"

    def test_fold_with_offsets_drops_or_neutralizes_by_mode(self) -> None:
        text = f"a{_HIGH_SURROGATE}b"
        for mode in ("renderless", "nfkc_renderless", "ascii_printable"):
            folded = tors.fold_with_offsets(text, mode=mode)
            assert folded.original == text
            assert folded.text == "ab", mode
            assert folded.origins == [0, 2], mode
            assert tors.unfold_spans(folded, [(0, 1), (1, 2)]) == [(0, 1), (2, 3)]
        for mode in ("minimal", "default_ignorable", "nfkc_invisible", "nfkc_default_ignorable"):
            folded = tors.fold_with_offsets(text, mode=mode)
            assert folded.original == text
            assert folded.text == "a\ufffdb", mode
            assert folded.origins == [0, 1, 2], mode
            assert folded.text is not folded.original, mode
            assert tors.unfold_spans(folded, [(1, 2)]) == [(1, 2)]

    def test_adjacent_high_and_low_surrogates_keep_their_two_indices(self) -> None:
        # The pair is two Python characters; merging it into one scalar would
        # shift every later index and mis-map every span.
        text = f"a{_HIGH_SURROGATE}{_LOW_SURROGATE}b"
        folded = tors.fold_with_offsets(text, mode="renderless")
        assert folded.text == "ab"
        assert folded.origins == [0, 3]
        assert tors.unfold_spans(folded, [(1, 2)]) == [(3, 4)]

        kept = tors.fold_with_offsets(text, mode="minimal")
        assert kept.text == "a\ufffd\ufffdb"
        assert len(kept.text) == len(text)
        assert kept.origins == [0, 1, 2, 3]
        assert tors.unfold_spans(kept, [(1, 3)]) == [(1, 3)]

    def test_multibyte_text_and_literal_replacement_keep_distinct_source_indices(self) -> None:
        # Character indices, not UTF-8 byte offsets: two multibyte scalars
        # precede a masked high surrogate, a literal replacement, and a masked
        # low surrogate. Table-only `renderless` drops only the two surrogate
        # positions; `nfkc_renderless` also drops literal `U+FFFD`.
        text = f"é😀{_HIGH_SURROGATE}\ufffd{_LOW_SURROGATE}z"
        for mode in ("minimal", "default_ignorable", "nfkc_invisible", "nfkc_default_ignorable"):
            folded = tors.fold_with_offsets(text, mode=mode)
            assert folded.text == "é😀\ufffd\ufffd\ufffdz", mode
            assert folded.origins == [0, 1, 2, 3, 4, 5], mode

        renderless_folded = tors.fold_with_offsets(text, mode="renderless")
        assert renderless_folded.text == "é😀\ufffdz"
        assert renderless_folded.origins == [0, 1, 3, 5]
        assert tors.unfold_spans(renderless_folded, [(2, 3), (3, 4)]) == [(3, 4), (5, 6)]

        nfkc_renderless_folded = tors.fold_with_offsets(text, mode="nfkc_renderless")
        assert nfkc_renderless_folded.text == "é😀z"
        assert nfkc_renderless_folded.origins == [0, 1, 5]
        assert tors.unfold_spans(nfkc_renderless_folded, [(2, 3)]) == [(5, 6)]

        assert tors.strip_invisible(text, mode="renderless") == "é😀\ufffdz"
        ascii_folded = tors.fold_with_offsets(text, mode="ascii_printable")
        assert ascii_folded.text == "z"
        assert ascii_folded.origins == [5]

    def test_earlier_drops_and_nfkc_expansions_do_not_shift_the_surrogate_mask(self) -> None:
        # The first drop precedes the surrogates, and both ligatures expand to
        # two output characters under NFKC. Neither rewrite may advance the
        # positional mask or misattribute the printable literal U+FFFD in
        # table-only `renderless`; `nfkc_renderless` drops literal U+FFFD too.
        text = "\u200b\ufb01\ud800\ufffd\udc00\ufb01"

        invisible = tors.fold_with_offsets(text, mode="nfkc_invisible")
        assert invisible.text == "fi\ufffd\ufffd\ufffdfi"
        assert invisible.origins == [1, 1, 2, 3, 4, 5, 5]

        renderless = tors.fold_with_offsets(text, mode="nfkc_renderless")
        assert renderless.text == "fifi"
        assert renderless.origins == [1, 1, 5, 5]

        table = tors.fold_with_offsets(text, mode="renderless")
        assert table.text == "\ufb01\ufffd\ufb01"
        assert table.origins == [1, 3, 5]
        assert tors.strip_invisible(text, mode="renderless") == table.text

    def test_nfkc_renderless_drops_literal_replacement_char_with_exact_unfold_spans(self) -> None:
        source = "pass\ufffdword_hash"
        folded = tors.fold_with_offsets(source, mode="nfkc_renderless")
        assert folded.text == "password_hash"
        assert folded.origins == [0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13]
        assert tors.unfold_spans(folded, [(0, 13), (0, 8), (4, 13)]) == [(0, 14), (0, 9), (5, 14)]
        assert source[0:14] == "pass\ufffdword_hash"
        assert source[0:9] == "pass\ufffdword"
        assert source[5:14] == "word_hash"
        # `renderless`, `nfkc_invisible`, and `nfkc_default_ignorable` keep
        # literal U+FFFD.
        assert tors.fold_with_offsets(source, mode="renderless").text is source
        assert tors.fold_with_offsets(source, mode="nfkc_invisible").text is source
        assert tors.fold_with_offsets(source, mode="nfkc_default_ignorable").text is source

    def test_max_chars_applies_after_one_to_one_neutralization(self) -> None:
        text = f"a{_HIGH_SURROGATE}b"
        with pytest.raises(ValueError, match=r"max_chars \(2\)"):
            tors.fold_with_offsets(text, mode="minimal", max_chars=2)

        kept = tors.fold_with_offsets(text, mode="minimal", max_chars=3)
        assert kept.text == "a\ufffdb"
        assert kept.origins == [0, 1, 2]

        dropped = tors.fold_with_offsets(text, mode="renderless", max_chars=2)
        assert dropped.text == "ab"
        assert dropped.origins == [0, 2]

    def test_a_document_scale_surrogate_input_neutralizes_one_for_one(self) -> None:
        # Beyond a hypothesis-sized sample: the slow path decodes the
        # encoded text in chunks between surrogates, and a long input must
        # still yield exactly one replacement per surrogate (never three,
        # never one merged pair) with every index intact.
        text = ("a" + _HIGH_SURROGATE + _LOW_SURROGATE) * 25_000
        folded = tors.fold_with_offsets(text, mode="minimal")
        assert len(folded.text) == len(text)
        assert folded.text.count("\ufffd") == 50_000
        assert folded.origins == list(range(len(text)))
        assert tors.strip_invisible(text, mode="minimal") == folded.text

    def test_with_offsets_false_still_omits_the_map(self) -> None:
        folded = tors.fold_with_offsets(f"a{_HIGH_SURROGATE}b", mode="minimal", with_offsets=False)
        assert folded.text == "a\ufffdb"
        assert folded.origins is None

    def test_surrogate_bearing_input_is_never_returned_as_the_original_object(self) -> None:
        text = f"{_LOW_SURROGATE}abc"
        stripped = tors.strip_invisible(text, mode="minimal")
        assert stripped == "\ufffdabc"
        assert stripped is not text
        folded = tors.fold_with_offsets(text, mode="minimal")
        assert folded.text is not text
        assert folded.text is not folded.original

    def test_a_str_subclass_encode_override_cannot_intercept_the_boundary(self) -> None:
        """The boundary reads the string's content through the builtin type,
        not the caller's ``encode`` method: a subclass cannot make the
        extraction lie about (or hide) its surrogates."""

        class Hostile(str):
            def encode(self, *args: object, **kwargs: object) -> bytes:
                raise RuntimeError("caller code must not run at the boundary")

        assert tors.strip_invisible(Hostile(f"a{_HIGH_SURROGATE}b"), mode="renderless") == "ab"
        assert tors.has_visible_ink(Hostile(f"a{_HIGH_SURROGATE}b")) is True

    @given(text=_ASCII_SURROGATE_TEXT)
    @settings(max_examples=300)
    def test_fold_offsets_apply_the_one_to_one_neutralization(self, text: str) -> None:
        neutral = _neutralized(text)
        has_surrogate = any(_is_surrogate(ch) for ch in text)
        for mode in ("minimal", "default_ignorable", "nfkc_invisible", "nfkc_default_ignorable"):
            folded = tors.fold_with_offsets(text, mode=mode)
            assert folded.text == neutral, mode
            # A neutralized input is never the true identity, so it always
            # carries the 1:1 map; surrogate-free text folds to itself and
            # reports no map at all.
            assert folded.origins == (list(range(len(text))) if has_surrogate else None), mode
        kept = [index for index, ch in enumerate(text) if not _is_surrogate(ch)]
        expected = "".join(text[index] for index in kept)
        for mode in ("renderless", "nfkc_renderless"):
            folded = tors.fold_with_offsets(text, mode=mode)
            assert folded.text == expected, mode
            if not has_surrogate and len(kept) == len(text):
                assert folded.origins is None, mode
            else:
                assert folded.origins == kept, mode


# Material that exercises every branch of every table: kept ASCII, a control,
# each family of invisible, printable non-ASCII, a compatibility form, the
# ideographic full stop, and an astral scalar.
_ALPHABET = [
    "a",
    "Z",
    "0",
    " ",
    "\t",
    "\n",
    "\x00",
    "\x7f",
    "\u00ad",
    "\u200b",
    "\u200c",
    "\u2060",
    "\u2063",
    "\ufeff",
    "\u034f",
    "\u0301",
    "\u2800",
    "\u3164",
    "\uffa0",
    "\u2d7f",
    "\u3000",
    "\u3002",
    "\ufe12",
    "\uff61",
    "\uff21",
    "\u00a8",
    "\u00e9",
    "\u65e5",
    "\U0001f600",
    "\U000e0041",
    "\u00a0",
    "\u0130",
    "\u0131",
    "\u017f",
    "\u212a",
    "\ufb01",
    "\ufffd",
]
_TEXT = st.text(alphabet=st.sampled_from(_ALPHABET), max_size=40)

_STRIP_MODES = ("minimal", "default_ignorable", "renderless")


class TestFoldConsistency:
    """The two spellings of the same table rule must agree, and the offset
    map must point at the source characters it claims. These are the
    invariants ``strip_invisible`` (a long-lived ``Cow`` filter) and
    ``fold_with_offsets`` (the offset-mapped rewrite) could drift apart on,
    so they are pinned over generated text rather than a fixed corpus."""

    @given(text=_TEXT)
    @settings(max_examples=300)
    def test_fold_text_matches_strip_invisible_for_the_strip_modes(self, text: str) -> None:
        for mode in _STRIP_MODES:
            assert tors.fold_with_offsets(text, mode=mode).text == tors.strip_invisible(
                text, mode=mode
            ), mode

    @given(text=_TEXT)
    @settings(max_examples=300)
    def test_table_offsets_point_at_the_source_character(self, text: str) -> None:
        for mode in [*_STRIP_MODES, "ascii_printable"]:
            folded = tors.fold_with_offsets(text, mode=mode)
            if folded.origins is None:
                assert folded.text == text, mode
                continue
            assert len(folded.origins) == len(folded.text), mode
            assert folded.origins == sorted(folded.origins), mode
            # Every table mode copies its kept scalars verbatim, so each
            # output character must equal the source character its origin
            # index names.
            assert [folded.original[index] for index in folded.origins] == list(folded.text), mode

    @given(text=_TEXT)
    @settings(max_examples=300)
    def test_nfkc_offsets_match_an_independent_per_scalar_fold(self, text: str) -> None:
        expected_text_parts: list[str] = []
        expected_origins: list[int] = []
        for index, ch in enumerate(text):
            if ch in MINIMAL:
                continue
            expanded = unicodedata.normalize("NFKC", ch).replace("\u3002", ".")
            expected_text_parts.append(expanded)
            expected_origins.extend([index] * len(expanded))
        expected_text = "".join(expected_text_parts)

        folded = tors.fold_with_offsets(text, mode="nfkc_invisible")

        assert folded.text == expected_text
        if expected_text == text and expected_origins == list(range(len(text))):
            assert folded.origins is None
        else:
            assert folded.origins == expected_origins
        if folded.text:
            (whole,) = tors.unfold_spans(folded, [(0, len(folded.text))])
            assert whole == (expected_origins[0], expected_origins[-1] + 1)

    @given(text=_TEXT)
    @settings(max_examples=300)
    def test_nfkc_default_ignorable_offsets_match_an_independent_per_scalar_fold(
        self, text: str
    ) -> None:
        expected_text_parts: list[str] = []
        expected_origins: list[int] = []
        for index, ch in enumerate(text):
            if tors.strip_invisible(ch, mode="default_ignorable") == "":
                continue
            for expanded in unicodedata.normalize("NFKC", ch):
                if tors.strip_invisible(expanded, mode="default_ignorable") == "":
                    continue
                if expanded == "\u3002":
                    expanded = "."
                expected_text_parts.append(expanded)
                expected_origins.append(index)
        expected_text = "".join(expected_text_parts)

        folded = tors.fold_with_offsets(text, mode="nfkc_default_ignorable")

        assert folded.text == expected_text
        if expected_text == text:
            assert folded.origins is None
        else:
            assert folded.origins == expected_origins
        if folded.text:
            (whole,) = tors.unfold_spans(folded, [(0, len(folded.text))])
            assert whole == (expected_origins[0], expected_origins[-1] + 1)

    @given(text=_TEXT)
    @settings(max_examples=300)
    def test_nfkc_renderless_offsets_match_an_independent_per_scalar_fold(self, text: str) -> None:
        """The combined mode drops ``renderless``'s whole set plus literal
        ``U+FFFD``, then applies ``nfkc_invisible``'s per-scalar NFKC and folds
        the Turkish I outliers. ``renderless`` is the crate's separately pinned
        classification of "renders nothing", so composing it with the explicit
        ``U+FFFD`` drop keeps the two rules from drifting apart."""
        expected_text_parts: list[str] = []
        expected_origins: list[int] = []
        for index, ch in enumerate(text):
            if ch == "\ufffd" or tors.strip_invisible(ch, mode="renderless") == "":
                continue
            for expanded in unicodedata.normalize("NFKC", ch):
                if expanded == "\ufffd" or tors.strip_invisible(expanded, mode="renderless") == "":
                    continue
                if expanded in ("\u0130", "\u0131"):
                    expanded = "i"
                elif expanded == "\u3002":
                    expanded = "."
                expected_text_parts.append(expanded)
                expected_origins.append(index)
        expected_text = "".join(expected_text_parts)

        folded = tors.fold_with_offsets(text, mode="nfkc_renderless")

        assert folded.text == expected_text
        if expected_text == text:
            assert folded.origins is None
        else:
            assert folded.origins == expected_origins
        if folded.text:
            (whole,) = tors.unfold_spans(folded, [(0, len(folded.text))])
            assert whole == (expected_origins[0], expected_origins[-1] + 1)

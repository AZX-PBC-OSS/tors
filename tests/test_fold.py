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
  ideographic full stop optionally folded to ``.``, and ``nfkc_renderless``
  drops ``renderless``'s whole set before the same per-scalar NFKC, folding
  the Turkish dotted/dotless I to ``i`` as well.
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
  frozen ``FoldedText``, and lone surrogates raising ``UnicodeEncodeError``.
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

# The crate's pinned UCD (unicode-normalization 0.1.25).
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

    The sampled universe is the whole BMP (minus the surrogate range, which no
    ``str`` can hold) plus a strided astral sweep, so every table range edge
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
        assert (
            tors.fold_with_offsets("a\u3164\u2800b\u200bc", mode="nfkc_renderless").text == "abc"
        )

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
        for mode in ["ascii_printable", "nfkc_invisible", "nfkc_renderless", "", "RENDERLESS"]:
            with pytest.raises(ValueError, match="mode must be one of"):
                tors.strip_invisible("a", mode=mode)  # type: ignore[arg-type]

    def test_fold_with_offsets_rejects_unknown_modes(self) -> None:
        with pytest.raises(ValueError, match="mode must be one of"):
            tors.fold_with_offsets("a", mode="nfkc")  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="nfkc_invisible"):
            tors.fold_with_offsets("a", mode="nope")  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="nfkc_renderless"):
            tors.fold_with_offsets("a", mode="nope")  # type: ignore[arg-type]

    def test_fold_fullstop_true_is_refused_on_the_non_nfkc_modes(self) -> None:
        for mode in ["renderless", "default_ignorable", "minimal", "ascii_printable"]:
            with pytest.raises(ValueError, match="nfkc_invisible"):
                tors.fold_with_offsets("a", mode=mode, fold_fullstop=True)

    def test_fold_fullstop_true_is_accepted_on_both_nfkc_modes(self) -> None:
        for mode in ("nfkc_invisible", "nfkc_renderless"):
            assert tors.fold_with_offsets("\u3002", mode=mode, fold_fullstop=True).text == "."

    def test_lone_surrogates_raise_unicode_encode_error(self) -> None:
        surrogate = "\ud800"
        with pytest.raises(UnicodeEncodeError):
            tors.has_visible_ink(surrogate)
        with pytest.raises(UnicodeEncodeError):
            tors.strip_invisible(surrogate)
        with pytest.raises(UnicodeEncodeError):
            tors.fold_with_offsets(surrogate)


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
    "\ufeff",
    "\u034f",
    "\u0301",
    "\u2800",
    "\u3164",
    "\u2d7f",
    "\u3000",
    "\u3002",
    "\uff21",
    "\u00e9",
    "\u65e5",
    "\U0001f600",
    "\u00a0",
    "\u0130",
    "\u0131",
    "\u017f",
    "\u212a",
    "\ufb01",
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
    def test_nfkc_renderless_offsets_match_an_independent_per_scalar_fold(
        self, text: str
    ) -> None:
        """The combined mode is ``renderless``'s drop set composed with
        ``nfkc_invisible``'s per-scalar NFKC, plus the Turkish I outliers.
        ``renderless`` is the crate's separately pinned classification of
        "renders nothing", so it is the oracle that keeps the two rules from
        drifting apart."""
        expected_text_parts: list[str] = []
        expected_origins: list[int] = []
        for index, ch in enumerate(text):
            if tors.strip_invisible(ch, mode="renderless") == "":
                continue
            for expanded in unicodedata.normalize("NFKC", ch):
                if tors.strip_invisible(expanded, mode="renderless") == "":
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


def test_detach_routing_is_static_across_the_fold_family() -> None:
    """Static detach-routing pin for the GIL contract the API reference's
    opening paragraph states: every function releases the GIL for its whole
    native pass, with two named exceptions — and ``unfold_spans`` is the
    fold family's one.

    - ``unfold_spans`` must NOT contain a ``py.detach`` (nor route through
      ``detached_transform``): it has no native pass to release — every step
      of the walk reads or constructs Python objects under the GIL (the
      span extraction, the per-span tuple or fresh dict, the output list),
      so its GIL-held residue is the whole walk plus the marshalling, paid
      inline. Unlike ``utf8_byte_len``'s O(1) core, a detach here would
      bracket real work — but work that itself requires the GIL, so it
      would release nothing and would dress the wrapper up as releasing
      GIL the docs say it does not.
    - the other three fold-family wrappers MUST route their cores through a
      detach: ``has_visible_ink`` carries the whole O(n) scan under one
      ``py.detach``; ``strip_invisible`` and ``fold_with_offsets`` route
      through ``detached_transform`` / ``py.detach`` respectively. The
      heartbeat cells (tests/test_gil_release.py) are the dynamic backstop;
      this is the static one, parsed from each ``pub fn`` to the next.

    Airtight spelling (the same shape as
    tests/test_utf8_byte_len.py::test_detach_routing_is_static_in_both_wrappers):
    each body is parsed from its ``pub fn {name}`` to the next ``pub fn``
    (or EOF), with ``//`` line comments stripped (a comment naming the
    mechanism must not trip the check).
    """
    import pathlib

    src = pathlib.Path(__file__).parent.parent.joinpath("src", "py", "fold.rs").read_text()

    def body_of(name: str) -> str:
        start = src.index(f"pub fn {name}")
        next_fn = src.find("\npub fn ", start + 1)
        body = src[start:] if next_fn == -1 else src[start:next_fn]
        # The function extent must close: a top-level `}` ends the body
        # (guards against the slice running past the function when the
        # next-pub-fn search misses).
        assert "\n}" in body, f"{name} body has no closing brace"
        return "\n".join(
            line.split("//")[0] for line in body.splitlines()
        )

    unfold_body = body_of("unfold_spans")
    assert "py.detach" not in unfold_body and "detached_transform" not in unfold_body, (
        "unfold_spans re-gained a py.detach / detached_transform route: the "
        "wrapper has no native pass to release — its GIL-held residue is the "
        "O(spans) argument walk plus the output marshalling, which the API "
        "reference's opening contract and its `## tors.unfold_spans` section "
        "name as the second deliberate exception"
    )
    ink_body = body_of("has_visible_ink")
    assert (
        "py.detach(|| fold_impl::has_visible_ink" in ink_body
    ), "has_visible_ink lost its py.detach-routed core call"
    strip_body = body_of("strip_invisible")
    assert (
        "detached_transform(py, text, move |s| fold_impl::strip_invisible" in strip_body
    ), "strip_invisible lost its detached_transform-routed core call"
    fold_body = body_of("fold_with_offsets")
    assert (
        ".detach(|| fold_impl::fold_with_offsets" in fold_body
    ), "fold_with_offsets lost its py.detach-routed core call"

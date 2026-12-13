"""Contract gate for the standalone normalization forms:
``tors.nfc / nfd / nfkc / nfkd``: ``unicodedata.normalize(form, text)`` in one
GIL-released pass. ``unicodedata.normalize`` is the original GIL-held whole-text
C call this class exists for (a 12 MiB decomposed corpus holds the GIL for the
whole transform); the standalone forms expose each form without normalize's
folding/collapsing/strip stages.

Parity is pinned three ways, complementary by construction: the exhaustive
decomposable-codepoint and Hangul sweeps in tests/test_parity.py (every
decomposable codepoint under all four forms, both raw and NFD-rendered inputs,
per CI matrix leg), the hypothesis differentials below (arbitrary and
pathological text, including strings whose NFD is 3x their composed size), and
the behavioral pins that distinguish the forms from each other and from the
pipeline (compat decompositions fire under the K-forms and only under them).

The exhaustive-sweep confound note, extended per form: the NFC sweep
carves out {U+2000, U+2001} because ``tors.normalize`` strips whitespace-only
results, the strip stage confounds raw NFC parity there. The standalone forms
have no strip stage, so the confound does not exist for them; that is pinned
explicitly in tests/test_parity.py (raw equality, whitespace preserved) rather
than silently assumed.

The fifth member of the family, ``tors.strip_accents``, is the accent-fold
sanitizer built on the same tables: NFC of the canonical decomposition minus
every combining mark. It is a transform rather than a form (a changed input
comes back composed), so it has its own contract class below with
``unicodedata`` as the oracle.
"""

from __future__ import annotations

import unicodedata

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import tors
from reference import pathological_text

# Built from codepoints (pure-ASCII source, per the suite's convention):
_E_ACUTE_PRECOMPOSED = chr(0x00E9)
_COMBINING_ACUTE = chr(0x0301)
_LIGATURE_FI = chr(0xFB01)
_HW_BEGIN = chr(0xFF61)  # halfwidth ideographic full stop, a compat-only mapping
_FORMS = ("NFC", "NFD", "NFKC", "NFKD")
_TORS_FORMS = {"NFC": tors.nfc, "NFD": tors.nfd, "NFKC": tors.nfkc, "NFKD": tors.nfkd}

# The accent-folding contract's fixed vocabulary: one piece per behaviour that
# matters (a base letter, a precomposed and a decomposed accent, each mark
# category, a compatibility-only mapping, composed Hangul and its jamo, CJK).
# Every codepoint here is classified identically by all supported
# interpreters' UCD, so the ``unicodedata`` oracle below is exact on every CI
# leg rather than approximation that the crate's newer tables could trip.
_HANGUL_SYLLABLES = chr(0xD55C) + chr(0xAE00)
_HANGUL_JAMO = "".join(chr(cp) for cp in (0x1112, 0x1161, 0x11AB, 0x1100, 0x1173, 0x11AF))
_DEVANAGARI_KA = chr(0x0915)
_DEVANAGARI_VOWEL_SIGN_I = chr(0x093F)  # Mc, a spacing mark
_ENCLOSING_KEYCAP = chr(0x20E3)  # Me, an enclosing mark
_EMOJI_VARIATION_SELECTOR = chr(0xFE0F)  # Mn
_COMBINING_DIAERESIS = chr(0x0308)
_COMBINING_DOT_BELOW = chr(0x0323)  # ccc 220, reorders before the acute's 230
_A_RING_ACUTE = chr(0x01FB)  # one precomposed scalar, three decomposed scalars
_MARK_CATEGORIES = ("Mn", "Mc", "Me")
_STRIP_PIECES = (
    "a",
    "1",
    " ",
    _E_ACUTE_PRECOMPOSED,
    _COMBINING_ACUTE,
    _COMBINING_DIAERESIS,
    _COMBINING_DOT_BELOW,
    _A_RING_ACUTE,
    _LIGATURE_FI,
    chr(0xFF01),
    _HANGUL_SYLLABLES,
    _HANGUL_JAMO,
    _DEVANAGARI_KA,
    _DEVANAGARI_VOWEL_SIGN_I,
    _ENCLOSING_KEYCAP,
    _EMOJI_VARIATION_SELECTOR,
    chr(0x65E5) + chr(0x672C) + chr(0x8A9E),
)
_STRIP_TEXTS = st.lists(st.sampled_from(_STRIP_PIECES), max_size=12).map("".join)


class TestHypothesisParity:
    @given(pathological_text())
    @settings(max_examples=500)
    def test_nfc_nfd_agree_with_the_interpreter_on_pathological_text(self, text: str) -> None:
        for form in ("NFC", "NFD"):
            assert _TORS_FORMS[form](text) == unicodedata.normalize(form, text), form

    @given(pathological_text())
    @settings(max_examples=500)
    def test_nfkc_nfkd_agree_with_the_interpreter_on_pathological_text(self, text: str) -> None:
        for form in ("NFKC", "NFKD"):
            assert _TORS_FORMS[form](text) == unicodedata.normalize(form, text), form

    @given(st.text(alphabet=st.characters(exclude_categories=("Cn", "Cs")), max_size=64))
    @settings(max_examples=500)
    def test_all_four_forms_agree_with_the_interpreter_on_arbitrary_assigned_text(
        self, text: str
    ) -> None:
        """Uniform random unicode over the codepoints the running interpreter
        assigns (``Cn`` unassigned and ``Cs`` surrogates excluded; the
        latter because a lone surrogate is refused at the ``&str`` argument
        boundary by contract; hypothesis's charmap is built from this
        interpreter's own ``unicodedata``, keyed on ``unidata_version``, so the
        exclusion is per-leg correct by construction), the complement of
        ``pathological_text``'s bias. Any assigned codepoint can appear, so
        this guards table entries the pathological strategy never draws.

        The unassigned codepoints are intentionally out of this property's
        domain, and that is a measured finding, not a dodge: tors's
        normalization tables (the ``unicode-normalization`` crate, 0.1.25)
        are Unicode 17.0.0, while this suite also runs on legs whose
        interpreters are behind (3.12 = ucd 15.0, 3.14 = ucd 16.0.0).
        Measured on the 3.12 leg, the only divergences between tors and the
        interpreter, over every non-surrogate codepoint, are on codepoints
        that leg leaves unassigned (i.e. tors normalizes characters the
        interpreter does not know exist yet): 20 new canonical decompositions
        (NFD: Todhri U+105C9/U+105E4, whose compositions pair a new base
        with the ancient U+0307, plus Tulu-Tigalari, Gurung Khema, and Kirat
        Rai precomposed marks), 36 compatibility mappings new in 16.0
        (NFKC/NFKD: the Outlined Latin capital letters and digits,
        U+1CCD6-U+1CCF9, ``<font>``-decomposing to ASCII), and the 1
        new-in-17.0 compatibility mapping (U+A7F1, mapped to ``"S"``), 57
        total under NFKD, 0 under NFC for single characters.
        No codepoint the interpreter assigns diverges in any form (pinned
        exhaustively by the confinement sweep in tests/test_parity.py), which
        is the load-bearing parity guarantee; a future crate or interpreter
        change that breaks it fails these tests loudly. On a ucd-17.0 leg
        (CPython 3.15) the residual is empty and this property's domain is the
        full range."""
        for form in _FORMS:
            assert _TORS_FORMS[form](text) == unicodedata.normalize(form, text), form


class TestFormBehavior:
    def test_nfc_composes_a_decomposed_sequence(self) -> None:
        assert tors.nfc("e" + _COMBINING_ACUTE) == _E_ACUTE_PRECOMPOSED

    def test_nfd_decomposes_a_precomposed_sequence(self) -> None:
        assert tors.nfd(_E_ACUTE_PRECOMPOSED) == "e" + _COMBINING_ACUTE

    def test_compat_decompositions_fire_only_under_the_k_forms(self) -> None:
        """The form-level distinction the pipeline pinned negatively
        (tests/test_parity.py's not-NFKC pin): the C-forms leave compatibility
        composites alone; the K-forms map them: U+FB01 "ﬁ" -> "f" + "i" under
        NFKD, "fi" under NFKC."""
        for form in ("NFC", "NFD"):
            assert _TORS_FORMS[form](_LIGATURE_FI) == _LIGATURE_FI, form
        assert tors.nfkc(_LIGATURE_FI) == "fi"
        assert tors.nfkd(_LIGATURE_FI) == "f" + "i"

    def test_fullwidth_to_halfwidth_is_a_compat_mapping(self) -> None:
        # U+FF01 fullwidth exclamation -> "!", the classic NFKC visual-folding
        # example; NFC must leave it fullwidth.
        assert tors.nfkc(chr(0xFF01)) == "!"
        assert tors.nfc(chr(0xFF01)) == chr(0xFF01)

    def test_unicode_17_compatibility_mapping_is_deterministic_on_older_interpreters(
        self,
    ) -> None:
        # U+A7F1 is unassigned in CPython 3.14's UCD 16.0.0 but has the
        # compatibility mapping <super> 0053 in tors's pinned UCD 17.0.0.
        # Pin the actual public outputs, not only the dependency's version
        # constant or a divergence budget that any wrong mapping would satisfy.
        ch = chr(0xA7F1)
        for form in ("NFC", "NFD"):
            assert _TORS_FORMS[form](ch) == ch, form
        for form in ("NFKC", "NFKD"):
            assert _TORS_FORMS[form](ch) == "S", form

    def test_the_empty_string_is_the_identity_in_every_form(self) -> None:
        for form in _FORMS:
            assert _TORS_FORMS[form]("") == "", form

    def test_forms_of_already_normalized_text_are_no_ops(self) -> None:
        text = "plain composed text"
        for form in _FORMS:
            assert _TORS_FORMS[form](text) == text, form

    def test_k_forms_decompose_the_decomposed_accent_further_to_nothing_new(
        self,
    ) -> None:
        """An acute accent has no compatibility mapping, so NFKC/NFKD of the
        decomposed pair equals NFC/NFD of it; the K-forms are supersets that
        add nothing here (guards against a K-table accidentally firing a
        canonical-only entry as compat)."""
        decomposed = "e" + _COMBINING_ACUTE
        assert tors.nfkc(decomposed) == _E_ACUTE_PRECOMPOSED
        assert tors.nfkd(decomposed) == decomposed

    def test_out_of_order_combining_marks_are_canonically_reordered(self) -> None:
        """Every combining-mark case elsewhere in this suite (and in
        ``reference.py``'s ``pathological_text`` strategy) either uses a
        single mark or marks already in canonical-combining-class order --
        the reordering algorithm itself (UAX #15's stable sort by ccc) was
        never exercised on hand-built, out-of-order input.
        ``a`` + acute (U+0301, ccc 230) + dot-below (U+0323, ccc 220), in
        that (wrong) order: NFD/NFC must reorder to dot-below-then-acute,
        matching the running interpreter exactly. Built via ``chr()`` rather
        than literal combining-mark characters in source, to sidestep any
        editor/encoding normalization of the source file itself."""
        acute = chr(0x0301)
        dot_below = chr(0x0323)
        text = "a" + acute + dot_below
        expected_nfd = unicodedata.normalize("NFD", text)
        # Sanity: the interpreter really does reorder here (dot-below's
        # lower ccc must sort first) -- otherwise this test would pass
        # vacuously even with a broken reordering implementation.
        assert expected_nfd == "a" + dot_below + acute
        assert tors.nfd(text) == expected_nfd
        assert tors.nfc(text) == unicodedata.normalize("NFC", text)
        assert tors.nfkd(text) == unicodedata.normalize("NFKD", text)
        assert tors.nfkc(text) == unicodedata.normalize("NFKC", text)


class TestArgumentContract:
    @pytest.mark.parametrize("form_name", _FORMS)
    @pytest.mark.parametrize(
        "not_str",
        [b"abc", bytearray(b"abc"), 123, None],
        ids=["bytes", "bytearray", "int", "none"],
    )
    def test_non_str_arguments_raise_type_error(self, form_name: str, not_str: object) -> None:
        with pytest.raises(TypeError):
            _TORS_FORMS[form_name](not_str)  # type: ignore[arg-type]

    @pytest.mark.parametrize("form_name", _FORMS)
    def test_lone_surrogates_are_refused_at_the_argument_boundary(self, form_name: str) -> None:
        """Same pyo3 ``&str`` boundary as ``tors.normalize`` /
        ``tors.finalize`` (pinned in tests/test_finalize.py's surrogate class):
        a str holding a lone surrogate cannot be UTF-8-borrowed, so the call
        raises ``UnicodeEncodeError`` ("surrogates not allowed") before any
        Rust code runs, the identical stdlib behavior happens at
        ``text.encode("utf-8")`` in a pure-Python pipeline."""
        with pytest.raises(UnicodeEncodeError, match="surrogates not allowed"):
            _TORS_FORMS[form_name]("\ud800")  # type: ignore[arg-type]


class TestIdentityReturnContract:
    """The identity-return contract: when a form changes nothing, the
    caller gets the original object back (``f(s) is s``), CPython's own
    ``unicodedata.normalize`` fast-path idiom (``is_normalized`` quick check ->
    return input). Zero allocation, zero copy, zero marshalling: the GIL model
    in the crate docs records this as the zero-cost path. Two lanes make the
    contract complete: the quick check proves it up front for QC-Yes inputs,
    and an output==input comparison after the full pass catches the
    QC-Maybe-but-already-normalized class (canonically-ordered combining marks
    with no composable pair)."""

    # Quick-check-Yes spellings per form: composed text for the C-forms,
    # decomposed text for the D-forms (each is that form's fixed point; the
    # K-forms' fixed points are decomposed and compat-free).
    _CLEAN: dict[str, str] = {
        "NFC": "caf\u00e9 na\u00efve composed text",
        "NFD": "cafe\u0301 na\u0301ve decomposed text",
        "NFKC": "caf\u00e9 plain composed text",
        "NFKD": "plain text cafe\u0301",
    }

    @pytest.mark.parametrize("form_name", _FORMS)
    def test_quick_check_yes_inputs_return_the_same_object(self, form_name: str) -> None:
        clean = self._CLEAN[form_name]
        assert _TORS_FORMS[form_name](clean) is clean, form_name

    @pytest.mark.parametrize("form_name", _FORMS)
    def test_transform_bearing_inputs_return_a_new_object(self, form_name: str) -> None:
        dirty = {
            "NFC": "cafe\u0301",  # composes
            "NFD": "caf\u00e9",  # decomposes
            "NFKC": "\ufb01",  # compat ligature fires
            "NFKD": "\ufb01",
        }[form_name]
        result = _TORS_FORMS[form_name](dirty)
        assert result == unicodedata.normalize(form_name, dirty), form_name
        assert result is not dirty, form_name

    def test_qc_maybe_value_identity_input_returns_the_same_object(self) -> None:
        # "q" + ogonek + acute: canonically ordered, no composable pair; NFC
        # is the identity but the quick check is Maybe, so only the
        # post-pass output==input comparison can see it.
        text = "q\u0328\u0301"
        assert unicodedata.normalize("NFC", text) == text
        assert tors.nfc(text) is text

    @given(pathological_text())
    @settings(max_examples=500)
    def test_value_identity_implies_object_identity(self, text: str) -> None:
        # The complete contract as one property: whenever the form's output
        # equals the input, the returned object is the input; the two lanes
        # above are the mechanism, this is the promise.
        for form in _FORMS:
            result = _TORS_FORMS[form](text)
            if result == text:
                assert result is text, form


class TestStripAccents:
    """``tors.strip_accents``: ``NFC(NFD(text) minus General_Category=Mark)``.

    The contract has four observable parts: Latin diacritics fold, every
    mark category is dropped, other scripts survive (Hangul recomposes to the
    syllables the caller wrote rather than staying as jamo), and the answer is
    the NFC form of a mark-free decomposition. ``unicodedata`` is the oracle;
    the fixed vocabulary above keeps that oracle exact on every supported
    interpreter. The sample-level pins come first so a failure names the
    behaviour, the property comes last so it covers the combinations a hand
    written case would miss.
    """

    def test_folds_latin_diacritics_and_preserves_hangul_syllables(self) -> None:
        text = _HANGUL_SYLLABLES + " caf" + _E_ACUTE_PRECOMPOSED
        assert tors.strip_accents(text) == _HANGUL_SYLLABLES + " cafe"

    def test_strips_marks_from_precomposed_and_decomposed_input(self) -> None:
        # Both spellings of the same word fold to the same term; the
        # decomposed one is the case a decomposition-is-a-no-op short circuit
        # gets wrong.
        assert tors.strip_accents("caf" + _E_ACUTE_PRECOMPOSED) == "cafe"
        assert tors.strip_accents("cafe" + _COMBINING_ACUTE) == "cafe"
        assert tors.strip_accents("e" + _COMBINING_ACUTE) == "e"

    def test_drops_every_mark_category(self) -> None:
        # Mn: the acute accent above. Mc: a Devanagari spacing vowel sign.
        # Me: an enclosing keycap (with its Mn variation selector).
        assert tors.strip_accents(_DEVANAGARI_KA + _DEVANAGARI_VOWEL_SIGN_I) == _DEVANAGARI_KA
        assert tors.strip_accents("1" + _EMOJI_VARIATION_SELECTOR + _ENCLOSING_KEYCAP) == "1"

    def test_leaves_compatibility_mappings_alone(self) -> None:
        # Canonical decomposition only: the ligature and the fullwidth
        # exclamation mark are the K-forms' business, not accent folding's.
        assert tors.strip_accents(_LIGATURE_FI) == _LIGATURE_FI
        assert tors.strip_accents(chr(0xFF01)) == chr(0xFF01)

    def test_recomposes_hangul_jamo_into_syllables(self) -> None:
        assert tors.strip_accents(_HANGUL_JAMO) == _HANGUL_SYLLABLES

    def test_a_mark_only_string_folds_to_the_empty_string(self) -> None:
        assert tors.strip_accents(_COMBINING_ACUTE) == ""

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "plain ascii text",
            _HANGUL_SYLLABLES,
            _HANGUL_JAMO,
            chr(0x65E5) + chr(0x672C) + chr(0x8A9E),
            "caf" + _E_ACUTE_PRECOMPOSED,
            "a" + _COMBINING_DOT_BELOW + _COMBINING_ACUTE,
            _A_RING_ACUTE,
        ],
        ids=[
            "empty",
            "ascii",
            "hangul-syllables",
            "hangul-jamo",
            "cjk",
            "precomposed-accent",
            "out-of-order-marks",
            "multi-mark-precomposed",
        ],
    )
    def test_output_is_nfc_and_mark_free_in_its_decomposition(self, text: str) -> None:
        result = tors.strip_accents(text)
        assert unicodedata.is_normalized("NFC", result)
        decomposed = unicodedata.normalize("NFD", result)
        assert not [ch for ch in decomposed if unicodedata.category(ch) in _MARK_CATEGORIES]

    @given(_STRIP_TEXTS)
    @settings(max_examples=400)
    def test_matches_the_unicodedata_oracle(self, text: str) -> None:
        decomposed = unicodedata.normalize("NFD", text)
        without_marks = "".join(
            ch for ch in decomposed if unicodedata.category(ch) not in _MARK_CATEGORIES
        )
        result = tors.strip_accents(text)
        assert result == unicodedata.normalize("NFC", without_marks), text
        # Value identity implies object identity, the family's contract.
        if result == text:
            assert result is text, text

    @pytest.mark.parametrize(
        "not_str",
        [b"abc", bytearray(b"abc"), 123, None],
        ids=["bytes", "bytearray", "int", "none"],
    )
    def test_non_str_arguments_raise_type_error(self, not_str: object) -> None:
        with pytest.raises(TypeError):
            tors.strip_accents(not_str)  # type: ignore[arg-type]

    def test_lone_surrogates_are_refused_at_the_argument_boundary(self) -> None:
        # Strict UTF-8, the same str-in boundary the four forms pin in
        # ``TestArgumentContract``: this sanitizer is not surrogate-total.
        with pytest.raises(UnicodeEncodeError, match="surrogates not allowed"):
            tors.strip_accents("a\ud800b")


class TestStripAccentsIdentityReturn:
    """The identity-return contract for the fold: unchanged input comes back
    as the caller's own object, so ``tors.strip_accents(s) is s`` holds
    exactly when the fold changes nothing."""

    @pytest.mark.parametrize(
        "clean",
        [
            "",
            "plain ascii text",
            _HANGUL_SYLLABLES,
            chr(0x65E5) + chr(0x672C) + chr(0x8A9E),
        ],
        ids=["empty", "ascii", "hangul-syllables", "cjk"],
    )
    def test_unchanged_inputs_return_the_same_object(self, clean: str) -> None:
        assert tors.strip_accents(clean) is clean

    def test_a_maybe_quick_check_input_it_leaves_alone_returns_the_same_object(self) -> None:
        # A lone Hangul vowel jamo quick-checks Maybe (it could compose with a
        # preceding consonant) yet carries no mark, so the fold leaves it
        # alone and only the value comparison can see that.
        lone_vowel = chr(0x1161)
        assert tors.strip_accents(lone_vowel) is lone_vowel

    def test_mark_bearing_input_returns_a_new_object(self) -> None:
        dirty = "caf" + _E_ACUTE_PRECOMPOSED
        result = tors.strip_accents(dirty)
        assert result == "cafe"
        assert result is not dirty

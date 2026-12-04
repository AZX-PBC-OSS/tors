"""Contract gate for ``tors.strip_controls``: every maximal run of scrubbed
characters becomes a single ASCII space, under either mode.

What this gate pins:

- regex parity for the default ``mode="c0"``: byte-identical to
  ``re.compile(r"[\\x00-\\x1f\\x7f]+").sub(" ", text)`` over a hypothesis
  corpus spanning C0, C1, DEL, multibyte text, and emoji: the three
  ta_worker call sites (fit/enrich/derive prompts) this replaces, so
  adoption changes no stored value.
- the ``mode="nonprintable"`` maximal scrub: every maximal run of
  ``str.isprintable()``-false scalars (C0, DEL, C1, U+2028/U+2029,
  format/bidi controls, non-ASCII spaces, unassigned/private-use) collapses
  to exactly one space, oracle-pinned against a run-collapse over CPython's
  own ``str.isprintable()`` across hypothesis Unicode text (BMP + astral;
  surrogate-free, the same pinned-table drift caveat the oracle documents),
  and the lone-surrogate lane below treats each surrogate as non-printable
  while the literal ``U+FFFD`` standing in for it stays printable.
- the ``mode="c0"`` lane neutralizes a lone surrogate to ``U+FFFD`` in place
  (not a C0 control, so not scrubbed) while ``mode="nonprintable"`` collapses
  it with its surrounding non-printable run.
- run collapse: one control or a hundred adjacent ones yield exactly one
  space, including the full C0 range plus DEL in a single run.
- scope cuts of the default mode: C1 controls (U+0080-U+009F) pass through
  untouched there (deliberate: the adopted regexes do not cover them
  either); tab, newline, and CR are scrubbed (they are C0): pinned
  literally, since that surprises callers reaching for this on multi-line
  prose.
- no edge strip: edge runs become edge spaces; stripping is the caller's.
- identity: no scrubbed character under the requested mode returns the
  original object (``is``), for both modes.
- the mode boundary: unknown modes raise ``ValueError`` naming
  ``('c0', 'nonprintable')``; a non-``str`` is the TypeError (pyo3's own
  message), never a silent coercion.
- composition: ``mode="nonprintable"`` feeds the log, secret, and PII
  scrubbers printable, valid-UTF-8 text on inputs carrying C1 controls,
  bidi format characters, non-ASCII spaces, and lone surrogates, and the
  credential in it is still redacted.
"""

from __future__ import annotations

import re
import unicodedata

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tors import scrub_log_text, scrub_pii, scrub_secrets, strip_controls

_ORACLE = re.compile(r"[\x00-\x1f\x7f]+")

_TORS_UCD = (16, 0)
_INTERPRETER_UCD = tuple(int(part) for part in unicodedata.unidata_version.split("."))[:2]
# On an older interpreter, Cn is ambiguous between scalars unassigned in both
# databases and assignments added by tors's pinned UCD. Keep the running-
# interpreter oracle to assigned scalars there; literal Cn pins and test_fold's
# cross-UCD differential cover the assignment-drift half. A newer interpreter
# cannot distinguish its new assignments either, so those two properties skip
# explicitly rather than comparing against the wrong Unicode version.
_ISPRINTABLE_TEXT = (
    st.text(max_size=300)
    if _INTERPRETER_UCD >= _TORS_UCD
    else st.text(
        alphabet=st.characters(exclude_categories=("Cs", "Cn")),
        max_size=300,
    )
)

_TEXT = st.text(
    alphabet=st.characters(
        whitelist_categories=("L", "N", "Zs", "P", "Mn", "Mc", "Cf", "Cc"),
        max_codepoint=0x2FFFF,
    ),
    max_size=300,
)


class TestRegexParity:
    @given(text=_TEXT)
    @settings(max_examples=500)
    def test_matches_the_adopted_regex_exactly(self, text: str) -> None:
        assert strip_controls(text) == _ORACLE.sub(" ", text)

    @given(text=_TEXT)
    @settings(max_examples=200)
    def test_identity_when_nothing_to_scrub(self, text: str) -> None:
        if _ORACLE.search(text) is None:
            assert strip_controls(text) is text

    def test_explicit_c0_is_the_default(self) -> None:
        # The named default is the same contract the bare call runs: the
        # mode parameter widens the surface without touching adopted
        # callers.
        text = "score: 4\x00\x01great\x7f\u0085"
        assert strip_controls(text, mode="c0") == strip_controls(text)

    def test_explicit_c0_preserves_clean_input_identity(self) -> None:
        text = "plain text with default-mode pass-throughs: \u0085\u00a0"
        assert strip_controls(text, mode="c0") is text


class TestNonprintableMode:
    """mode="nonprintable": the maximal scrub, oracle-pinned against a
    run-collapse over CPython's own ``str.isprintable()``."""

    @staticmethod
    def _oracle(text: str) -> str:
        """The independent reference: every maximal run of non-printable
        scalars becomes one ASCII space, printable scalars pass through.
        CPython's ``str.isprintable()`` is the pinned classification, the
        same oracle ``tests/test_fold.py`` pins the shared Rust table
        against."""
        out: list[str] = []
        in_run = False
        for ch in text:
            if ch.isprintable():
                out.append(ch)
                in_run = False
            elif not in_run:
                out.append(" ")
                in_run = True
        return "".join(out)

    @pytest.mark.skipif(
        _INTERPRETER_UCD > _TORS_UCD,
        reason="running UCD is newer than tors's table; test_fold.py owns drift parity",
    )
    @given(text=_ISPRINTABLE_TEXT)
    @settings(max_examples=500)
    def test_matches_the_isprintable_run_collapse_oracle(self, text: str) -> None:
        # st.text() excludes surrogates by default: the lone-surrogate lane is
        # TestLoneSurrogates below, which adds them to the alphabet.
        assert strip_controls(text, mode="nonprintable") == self._oracle(text)

    @pytest.mark.skipif(
        _INTERPRETER_UCD > _TORS_UCD,
        reason="running UCD is newer than tors's table; test_fold.py owns drift parity",
    )
    @given(text=_ISPRINTABLE_TEXT)
    @settings(max_examples=200)
    def test_identity_when_every_scalar_is_printable(self, text: str) -> None:
        if all(ch.isprintable() for ch in text):
            assert strip_controls(text, mode="nonprintable") is text

    def test_each_control_class_collapses(self) -> None:
        # DEL, C1 endpoints, Zl/Zp, Cf bidi/ZWSP, non-ASCII Zs spaces,
        # unassigned, private-use.
        assert strip_controls("a\x7fb", mode="nonprintable") == "a b"
        assert strip_controls("a\u0080\u009fb", mode="nonprintable") == "a b"
        assert strip_controls("a\u2028\u2029b", mode="nonprintable") == "a b"
        assert strip_controls("a\u200b\u202e\u2066\u2069b", mode="nonprintable") == "a b"
        assert strip_controls("a\u00a0\u3000b", mode="nonprintable") == "a b"
        assert strip_controls("a\u0378\ue000b", mode="nonprintable") == "a b"

    def test_ascii_space_and_printables_untouched(self) -> None:
        text = "score: 4, caf\u00e9, \U0001f600, \u4e16"
        assert strip_controls(text, mode="nonprintable") is text

    def test_printable_default_ignorables_and_blank_fillers_are_preserved(self) -> None:
        # Nonprintable is deliberately narrower than renderless stripping:
        # these scalars can be invisible yet satisfy str.isprintable().
        text = "\u034f\u115f\u1160\u2800\u3164\ufe0f\uffa0"
        assert all(ch.isprintable() for ch in text)
        assert strip_controls(text, mode="nonprintable") is text

    def test_mixed_run_collapses_to_one_space(self) -> None:
        run = "a\x00\x7f\u0085\u202e\u00a0b"
        assert strip_controls(run, mode="nonprintable") == "a b"

    def test_edge_runs_become_edge_spaces_without_stripping(self) -> None:
        assert strip_controls("\u00a0abc", mode="nonprintable") == " abc"
        assert strip_controls("abc\u2028", mode="nonprintable") == "abc "
        assert strip_controls("\u0085", mode="nonprintable") == " "

    def test_output_is_idempotent(self) -> None:
        once = strip_controls("a\x00\u00a0\u202eb", mode="nonprintable")
        assert strip_controls(once, mode="nonprintable") is once

    def test_unknown_mode_names_the_accepted_set(self) -> None:
        with pytest.raises(
            ValueError,
            match=r"mode must be one of \('c0', 'nonprintable'\), not .bogus.",
        ):
            strip_controls("a", mode="bogus")  # type: ignore[arg-type]


class TestRunCollapse:
    def test_single_controls_become_single_spaces(self) -> None:
        assert strip_controls("a\x00b") == "a b"
        assert strip_controls("a\x1fb") == "a b"
        assert strip_controls("a\x7fb") == "a b"

    def test_whole_c0_range_plus_del_collapses_to_one_space(self) -> None:
        run = "a" + "".join(chr(cp) for cp in range(0x00, 0x20)) + "\x7f" + "b"
        assert strip_controls(run) == "a b"

    def test_adjacent_runs_stay_separate(self) -> None:
        assert strip_controls("a\x00b\x00c") == "a b c"

    def test_empty_text_is_identity(self) -> None:
        assert strip_controls("") == ""


class TestScopeCuts:
    def test_c1_controls_pass_through(self) -> None:
        assert strip_controls("\u0080") == "\u0080"
        assert strip_controls("a\u0085b") == "a\u0085b"

    def test_tab_newline_cr_are_scrubbed(self) -> None:
        assert strip_controls("a\tb") == "a b"
        assert strip_controls("a\nb") == "a b"
        assert strip_controls("a\rb") == "a b"
        assert strip_controls("a\r\nb") == "a b"

    def test_multibyte_text_around_controls_survives(self) -> None:
        assert strip_controls("caf\u00e9\x00\U0001f600") == "caf\u00e9 \U0001f600"


class TestEdges:
    def test_leading_run_becomes_leading_space(self) -> None:
        assert strip_controls("\x00abc") == " abc"

    def test_trailing_run_becomes_trailing_space(self) -> None:
        assert strip_controls("abc\x00") == "abc "

    def test_only_controls_becomes_one_space(self) -> None:
        assert strip_controls("\x00") == " "


class TestLoneSurrogates:
    """Lone surrogates are total input: the FFI boundary neutralizes each to one
    ``U+FFFD`` (index-preserving) and records the position as non-printable."""

    _TEXT = st.text(
        alphabet=st.one_of(
            st.characters(
                exclude_categories=("Cs",) if _INTERPRETER_UCD >= _TORS_UCD else ("Cs", "Cn"),
                max_codepoint=0x2FFF,
            ),
            st.characters(min_codepoint=0xD800, max_codepoint=0xDFFF),
        ),
        max_size=100,
    )

    @staticmethod
    def _is_surrogate(ch: str) -> bool:
        return 0xD800 <= ord(ch) <= 0xDFFF

    @classmethod
    def _oracle(cls, text: str) -> str:
        out: list[str] = []
        in_run = False
        for ch in text:
            if not cls._is_surrogate(ch) and ch.isprintable():
                out.append(ch)
                in_run = False
            elif not in_run:
                out.append(" ")
                in_run = True
        return "".join(out)

    def test_nonprintable_collapses_a_surrogate_with_its_run(self) -> None:
        assert strip_controls("a\ud800b", mode="nonprintable") == "a b"
        assert strip_controls("a\ud800\udc00b", mode="nonprintable") == "a b"
        assert strip_controls("\ud800a", mode="nonprintable") == " a"
        assert strip_controls("a\udc00", mode="nonprintable") == "a "

    def test_c0_neutralizes_a_surrogate_in_place(self) -> None:
        assert strip_controls("a\ud800b") == "a\ufffdb"
        assert strip_controls("a\ud800\udc00b") == "a\ufffd\ufffdb"
        # A surrogate is not C0, so clean C0 text around one keeps its shape.
        assert strip_controls("a\ud800\x00b") == "a\ufffd b"

    def test_a_literal_replacement_character_stays_printable(self) -> None:
        assert strip_controls("\ufffd\ud800", mode="nonprintable") == "\ufffd "
        assert strip_controls("\ufffd\ud800", mode="c0") == "\ufffd\ufffd"
        assert strip_controls("\ufffd", mode="nonprintable") == "\ufffd"

        # The literal replacement splits the two surrogate positions into
        # separate runs; multibyte text around them passes through unchanged.
        text = "é😀\ud800\ufffd\udc00z"
        assert strip_controls(text, mode="nonprintable") == "é😀 \ufffd z"

    def test_surrogate_bearing_input_is_never_returned_as_the_original_object(self) -> None:
        text = "\ud800abc"
        assert strip_controls(text) is not text
        assert strip_controls(text) == "\ufffdabc"

    @pytest.mark.skipif(
        _INTERPRETER_UCD > _TORS_UCD,
        reason="running UCD is newer than tors's table; test_fold.py owns drift parity",
    )
    @given(text=_TEXT)
    @settings(max_examples=500)
    def test_matches_the_isprintable_run_collapse_oracle(self, text: str) -> None:
        assert strip_controls(text, mode="nonprintable") == self._oracle(text)


class TestComposesWithScrubbers:
    """The display-sanitize-then-redact pipeline: ``mode="nonprintable"`` is
    the first stage an untrusted log line reaches and the scrubbers are the
    second.

    Each evasion class collapses to one ASCII space, so the scrubbers receive
    printable, valid-UTF-8 text and the credential in it is still found. (A
    secret *split* by one of these scalars becomes two space-separated tokens
    and is deliberately not rejoined: this mode scrubs, it does not fold.)"""

    @pytest.mark.parametrize(
        "evasion",
        ["\x85", "\u202e", "\u2066", "\u00a0", "\u3000", "\ud800"],
        ids=[
            "c1",
            "bidi-override",
            "bidi-isolate",
            "no-break-space",
            "ideographic-space",
            "lone-surrogate",
        ],
    )
    def test_a_scrubbed_line_is_printable_and_loses_its_credentials(self, evasion: str) -> None:
        text = f"password=hunter2{evasion}{evasion}AKIAIOSFODNN7EXAMPLE{evasion}"
        display = strip_controls(text, mode="nonprintable")
        assert display == "password=hunter2 AKIAIOSFODNN7EXAMPLE "
        assert all(ch.isprintable() for ch in display)
        # Valid UTF-8 even though the argument held a lone surrogate.
        assert display.encode("utf-8").decode("utf-8") == display

        scrubbed = scrub_log_text(display)
        assert scrubbed == "password=*** *** "
        assert scrub_secrets(display).startswith("password=hunter2 AKIA~")

    def test_the_secret_scrubber_sees_a_key_past_every_non_printable_class(self) -> None:
        text = "key:\x85\u202e\u00a0\u3000\ud800AKIAIOSFODNN7EXAMPLE\udc00"
        display = strip_controls(text, mode="nonprintable")
        assert display == "key: AKIAIOSFODNN7EXAMPLE "
        scrubbed = scrub_secrets(display)
        assert "AKIAIOSFODNN7EXAMPLE" not in scrubbed
        assert scrubbed.startswith("key: AKIA~")

    def test_the_pii_scrubber_sees_an_address_past_every_non_printable_class(self) -> None:
        text = "reach\x85me@example.com\u202e\u00a0or\u3000call\ud800"
        display = strip_controls(text, mode="nonprintable")
        assert display == "reach me@example.com or call "
        scrubbed = scrub_pii(display, ["contact_email"], salt="")
        assert "me@example.com" not in scrubbed
        # The correlation token keeps the domain and drops the local part.
        assert scrubbed.startswith("reach @example.com~")
        assert scrubbed.endswith(" or call ")


class TestArgumentBoundary:
    def test_non_str_argument_is_refused(self) -> None:
        """The boundary every sibling surface pins: a non-``str`` is the
        TypeError (pyo3's own message), never a silent coercion."""
        with pytest.raises(TypeError):
            strip_controls(123)  # type: ignore[arg-type]

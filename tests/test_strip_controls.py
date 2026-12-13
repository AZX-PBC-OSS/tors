"""Contract gate for ``tors.strip_controls``: scrubbed runs become one ASCII
space by default, or are deleted under ``replacement=""``.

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
- composition: the scrub is transparent to legitimate multibyte text (a
  decomposed ``cafe`` and Hangul syllables pass through every mode and
  ANSI lane unchanged), so the ``strip_accents`` fold and the
  ``strip_unstorable`` deletion compose cleanly behind it; on a payload
  carrying every dirty class at once the three sanitizers together land
  printable, accent-free, and storable text (pinned in full in
  ``test_strip_unstorable.py``).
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

from tors import (
    scrub_log_text,
    scrub_pii,
    scrub_secrets,
    strip_accents,
    strip_controls,
    strip_unstorable,
)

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


class TestAnsiStripping:
    """strip_ansi=True: ANSI/VT500 escape sequences are removed in the same
    pass that scrubs control runs, and their payload never reaches the output."""

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("render\x1b[31mred\x1b[0m!", "renderred!"),
            ("a\x1b[1;31;48;5;232mred", "ared"),
            ("a\x1b[?25lb", "ab"),
            ("a\x1b]0;title\x07b", "ab"),
            ("a\x1b]8;;https://example.com\x1b\\link", "alink"),
            ("a\x1bP1;2|payload\x1b\\b", "ab"),
            ("a\x1bXpayload\x1b\\b", "ab"),
            ("a\x1b^payload\x1b\\b", "ab"),
            ("a\x1b_payload\x1b\\b", "ab"),
            ("a\x1bMb", "ab"),
            ("a\x1b7b", "ab"),
            ("a\u009b31mb", "ab"),
            ("a\u009b?25lb", "ab"),
            ("a\u009d0;title\u009cb", "ab"),
            ("a\u0090payload\u009cb", "ab"),
            ("a\u0098payload\u009cb", "ab"),
            ("a\u009epayload\u009cb", "ab"),
            ("a\u009fpayload\u009cb", "ab"),
        ],
    )
    def test_sequences_are_removed(self, text: str, expected: str) -> None:
        assert strip_controls(text, strip_ansi=True) == expected

    def test_strip_ansi_off_leaves_the_sequence_payload(self) -> None:
        assert strip_controls("render\x1b[31mred") == "render [31mred"

    @pytest.mark.parametrize(
        "text",
        ["keep\x1b[31", "keep\x1b]0;title", "keep\u009dpayload", "keep\x1b"],
    )
    def test_unterminated_sequences_are_dropped(self, text: str) -> None:
        assert strip_controls(text, strip_ansi=True) == "keep"

    def test_a_control_run_continues_across_a_removed_sequence(self) -> None:
        assert strip_controls("\x00\x1b[31m\x00", strip_ansi=True) == " "
        assert strip_controls("\x00\x1b[31m\x00", strip_ansi=True, replacement="") == ""
        assert strip_controls("\x00\x1b[31m\x00b", strip_ansi=True) == " b"

    def test_a_control_inside_a_sequence_executes_without_ending_it(self) -> None:
        # The VT500 table executes C0 in every state, so the newline is
        # scrubbed to a space and the escape keeps consuming its payload.
        assert strip_controls("foo\x1b\nbar", strip_ansi=True) == "foo ar"

    def test_non_ascii_text_is_classified_one_scalar_at_a_time(self) -> None:
        # Text around and after sequences survives, and a UTF-8 continuation
        # byte equal to an 8-bit C1 code never acts as one.
        assert strip_controls("\u00dc\x1b[31mred", strip_ansi=True) == "\u00dcred"
        assert strip_controls("\u041b\u0110\x1b[31mtext", strip_ansi=True) == "\u041b\u0110text"
        assert strip_controls("\u00a9\x1b[31mtext", strip_ansi=True) == "\u00a9text"
        # A payload scalar is dropped with its sequence, and "Ü"'s 0x9C
        # continuation byte does not terminate the OSC early: if it did, the
        # rest of the payload would print.
        assert strip_controls("\x1b]0;\u00dctitle\x07after", strip_ansi=True) == "after"

    def test_a_sequence_interrupted_by_non_ascii_restarts_in_ground(self) -> None:
        assert (
            strip_controls("\u00f6\x1b\U0001f600hello", strip_ansi=True)
            == "\u00f6\U0001f600hello"
        )
        assert strip_controls("\x1b\u009b31mhi", strip_ansi=True) == "hi"

    def test_controls_outside_a_sequence_keep_their_mode_classification(self) -> None:
        # Sequence bytes are deleted, but the tab, DEL and non-ASCII space
        # around them still reach the mode predicate.
        assert strip_controls("a\tb\x7f\x1b[31mc", strip_ansi=True) == "a b c"
        assert (
            strip_controls("a\tb\x7f\x1b[31mc", strip_ansi=True, replacement="")
            == "abc"
        )
        assert (
            strip_controls("a\u00a0\x1b[31mb", mode="nonprintable", strip_ansi=True)
            == "a b"
        )

    def test_non_sequence_text_scrubs_as_without_strip_ansi(self) -> None:
        # The scan that looks for an introducer never changes how a scalar
        # outside a sequence is classified, whether or not a 0xC2 lead byte
        # sent it down the sequence-aware lane.
        for text in ["a\x00b\x7fc", "a\u00a0\u2028b", "caf\u00e9\u00bf"]:
            for mode in ("c0", "nonprintable"):
                assert strip_controls(text, mode=mode, strip_ansi=True) == strip_controls(
                    text, mode=mode
                )

    def test_default_options_reproduce_the_original_result(self) -> None:
        for text in [
            "plain",
            "a\x00b\x1fc\x7fd",
            "render\x1b[31mred\x00\x00text",
            "a\u0085\u00a0b",
            "\u009cstandalone\u009bnot-a-sequence",
        ]:
            for mode in ("c0", "nonprintable"):
                assert strip_controls(
                    text, mode=mode, strip_ansi=False, replacement=" "
                ) == strip_controls(text, mode=mode)

    def test_clean_input_keeps_object_identity(self) -> None:
        for text in ["", "plain text \U0001f600", "\u00a9\u00bf"]:
            assert strip_controls(text, strip_ansi=True) is text
        # A standalone 8-bit ST is C1, which c0 deliberately leaves alone.
        assert strip_controls("\u009c", strip_ansi=True) == "\u009c"

    def test_output_is_idempotent(self) -> None:
        for text in [
            "render\x1b[31mred\x00\x00text",
            "\x00\x1b[31m\x00",
            "a\u009b31m\u00dcb",
            "\x1b]0;title\x07tail",
            "unterminated\x1b[31",
        ]:
            once = strip_controls(text, strip_ansi=True)
            assert strip_controls(once, strip_ansi=True) is once

    def test_a_lone_surrogate_keeps_its_mode_classification(self) -> None:
        text = "a\ud800\x1b[31mb"
        assert strip_controls(text, mode="nonprintable", strip_ansi=True) == "a b"
        assert strip_controls(text, strip_ansi=True) == "a\ufffdb"

    def test_a_lone_surrogate_after_a_sequence_keeps_its_mask_index(self) -> None:
        # The deleted sequence and its astral payload precede the surrogate.
        # Confusing scalar indices with UTF-8 bytes or output positions would
        # leave the surrogate printable or scrub the following `b` instead.
        text = "a\x1b]0;\U0001f600\x07\ud800b"
        assert strip_controls(text, mode="nonprintable", strip_ansi=True) == "a b"


class TestReplacementPolicy:
    """replacement="" deletes every scrubbed character; any other value is
    refused, so a caller cannot amplify output through the scrub."""

    @pytest.mark.parametrize("mode", ["c0", "nonprintable"])
    @pytest.mark.parametrize("strip_ansi", [False, True])
    def test_delete_removes_scrubbed_characters(self, mode: str, strip_ansi: bool) -> None:
        assert (
            strip_controls("a\x00b", mode=mode, strip_ansi=strip_ansi, replacement="")
            == "ab"
        )
        assert (
            strip_controls("\x00abc", mode=mode, strip_ansi=strip_ansi, replacement="")
            == "abc"
        )
        assert strip_controls("\x00", mode=mode, strip_ansi=strip_ansi, replacement="") == ""
        assert (
            strip_controls("a\x00b\x00c", mode=mode, strip_ansi=strip_ansi, replacement="")
            == "abc"
        )
        if strip_ansi:
            assert (
                strip_controls(
                    "a\x00\x1b[31mb\x00c", mode=mode, strip_ansi=True, replacement=""
                )
                == "abc"
            )

    def test_delete_covers_the_nonprintable_scrub_set(self) -> None:
        assert (
            strip_controls(
                "a\u0085\u2028\u202e\u00a0b", mode="nonprintable", replacement=""
            )
            == "ab"
        )

    @given(text=_TEXT)
    @settings(max_examples=200)
    def test_c0_delete_is_exactly_the_c0_del_filter(self, text: str) -> None:
        expected = "".join(ch for ch in text if not (ch <= "\x1f" or ch == "\x7f"))
        assert strip_controls(text, replacement="") == expected

    def test_clean_input_keeps_identity(self) -> None:
        for text in ["", "plain \U0001f600 text"]:
            assert strip_controls(text, replacement="") is text
            assert strip_controls(text, strip_ansi=True, replacement="") is text

    def test_an_invalid_replacement_names_the_accepted_set(self) -> None:
        for invalid in ["  ", "_", "x", "delete"]:
            with pytest.raises(
                ValueError,
                match=r"replacement must be one of \(' ', ''\), not .*",
            ):
                strip_controls("text", replacement=invalid)  # type: ignore[arg-type]

    def test_an_invalid_mode_is_refused_before_an_invalid_replacement(self) -> None:
        with pytest.raises(ValueError, match=r"mode must be one of"):
            strip_controls("text", mode="bogus", replacement="x")  # type: ignore[arg-type]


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


class TestComposesWithTheSiblingSanitizers:
    """The scrub sits ahead of the accent fold and the storage deletion in
    the sanitize-then-store pipeline. That only works because it is
    transparent to the text those stages exist for: combining marks and
    Hangul syllables are printable and pass through every mode and ANSI
    lane, and the scrub's output is always strict UTF-8."""

    def test_decomposed_accents_and_hangul_survive_every_mode_and_ansi_lane(self) -> None:
        text = "cafe\u0301 \ud55c\uae00\x00\x1b[31m"
        for kwargs in (
            {},
            {"mode": "nonprintable"},
            {"strip_ansi": True},
            {"mode": "nonprintable", "strip_ansi": True},
        ):
            display = strip_controls(text, **kwargs)
            assert "cafe\u0301 \ud55c\uae00" in display, (kwargs, display)
            # ... so the accent fold downstream still sees them, and does
            # its work on the marks while leaving the Hangul alone.
            folded = strip_accents(display)
            assert folded.startswith("cafe \ud55c\uae00"), (kwargs, folded)

    def test_the_scrubbed_output_needs_no_further_storage_repair_here(self) -> None:
        # The scrub never emits an unstorable scalar: no NUL is written and
        # a lone surrogate collapses with its run (or neutralizes in place
        # under c0), so the storage deletion behind it is a no-op on this
        # lane's output.
        for kwargs in ({}, {"strip_ansi": True}, {"mode": "nonprintable", "strip_ansi": True}):
            display = strip_controls("a\x00\ud800b\x1b[31m", **kwargs)
            assert strip_unstorable(display) is display, (kwargs, display)


class TestArgumentBoundary:
    def test_non_str_argument_is_refused(self) -> None:
        """The boundary every sibling surface pins: a non-``str`` is the
        TypeError (pyo3's own message), never a silent coercion."""
        with pytest.raises(TypeError):
            strip_controls(123)  # type: ignore[arg-type]

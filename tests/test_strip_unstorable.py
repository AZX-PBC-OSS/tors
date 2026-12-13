"""Contract gate for ``tors.strip_unstorable``: the storage-safety deletion.

A PostgreSQL ``text``/``varchar`` value and a ``jsonb`` string value cannot
hold ``U+0000``, and neither can hold a lone UTF-16 surrogate (the database
rejects the first, and standard UTF-8 cannot encode the second). Every other
scalar is storable, including newlines, tabs, the remaining C0 and C1
controls, and a literal ``U+FFFD``.

What this gate pins:

- exact deletion: every ``U+0000`` goes, wherever it sits and however many
  are adjacent, and nothing else goes;
- verbatim preservation: ``\\n``, ``\\r``, ``\\t``, the rest of C0
  (``U+0001``..``U+001F``), DEL, C1 controls, a literal ``U+FFFD``,
  combining marks, CJK, and astral emoji survive unchanged;
- lone-surrogate deletion: a lone high surrogate, a lone low surrogate, and
  an adjacent high+low pair (two Python characters, which a JavaScript
  engine would encode as one astral scalar) are each deleted, so the output
  is always valid UTF-8, while a real astral scalar beside them stays;
- identity: clean text comes back as the same object
  (``tors.strip_unstorable(s) is s``), including text holding a literal
  ``U+FFFD``, ``\\n``, ``\\t``, or ``\\x01``, and the second call on any
  result is the same object (idempotence);
- the boundary: a non-``str`` argument raises ``TypeError`` (pyo3's own
  message), never a silent coercion.
"""

from __future__ import annotations

import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tors import strip_unstorable

_HIGH = "\ud800"
_LOW = "\udc00"
_PAIR = _HIGH + _LOW

_TEXT = st.text(max_size=200)


def _storable(text: str) -> bool:
    """The two properties a PostgreSQL string value needs: no NUL, and text
    that encodes as UTF-8 (so no lone surrogate survives)."""
    if "\x00" in text:
        return False
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _surrogate_at(position: str, surrogate: str) -> tuple[str, str]:
    """The argument and the expected result for one lone-surrogate position."""
    return {
        "start": (surrogate + "abc", "abc"),
        "middle": ("a" + surrogate + "b", "ab"),
        "end": ("abc" + surrogate, "abc"),
    }[position]


class TestNulDeletion:
    def test_every_nul_is_deleted_wherever_it_sits(self) -> None:
        assert strip_unstorable("\x00") == ""
        assert strip_unstorable("a\x00b") == "ab"
        assert strip_unstorable("\x00ab") == "ab"
        assert strip_unstorable("ab\x00") == "ab"
        assert strip_unstorable("a\x00\x00b") == "ab"
        assert strip_unstorable("\x00\x00") == ""

    def test_only_nul_is_deleted(self) -> None:
        # Newline, CR, tab, the remaining C0 range, DEL, C1, and a literal
        # replacement character are all storable and all survive.
        text = "line\none\ttwo\rthree\x01\x1f\x7f\u0085\u009f\ufffdcafe\u0301"
        assert strip_unstorable(text) == text
        assert strip_unstorable(text) is text

    def test_nul_removal_keeps_the_rest_in_order(self) -> None:
        assert strip_unstorable("\x00a\x00b\x00") == "ab"
        assert strip_unstorable("caf\u00e9\x00\U0001f600") == "caf\u00e9\U0001f600"


class TestPreservation:
    def test_astral_and_multibyte_text_survives(self) -> None:
        text = "caf\u00e9 \u4e16\u754c \U0001f600 \u0915\u093f"
        assert strip_unstorable(text) is text


class TestLoneSurrogates:
    @pytest.mark.parametrize("surrogate", [_HIGH, _LOW, _PAIR], ids=["high", "low", "pair"])
    @pytest.mark.parametrize("position", ["start", "middle", "end"])
    def test_a_lone_surrogate_is_deleted(self, surrogate: str, position: str) -> None:
        text, expected = _surrogate_at(position, surrogate)
        assert strip_unstorable(text) == expected

    def test_a_surrogate_beside_an_astral_scalar_is_deleted_alone(self) -> None:
        assert strip_unstorable("a" + _HIGH + "\U0001f600b") == "a\U0001f600b"
        assert strip_unstorable("a\ufffd" + _PAIR + "\U0001f600") == "a\ufffd\U0001f600"

    def test_astral_scalars_before_surrogates_keep_the_mask_aligned(self) -> None:
        text = "\U0001f600a" + _HIGH + "\U0001f600b" + _LOW + "\U0001f600"
        assert strip_unstorable(text) == "\U0001f600a\U0001f600b\U0001f600"

    def test_a_surrogate_bearing_argument_never_returns_the_same_object(self) -> None:
        text = "a" + _HIGH + "b"
        assert strip_unstorable(text) == "ab"
        assert strip_unstorable(text) is not text

    def test_surrogates_and_nuls_are_deleted_together(self) -> None:
        text = "a\x00b" + _HIGH + "c\x00d" + _LOW + "e"
        assert strip_unstorable(text) == "abcde"


class TestStorageSafety:
    @pytest.mark.parametrize(
        "text",
        [
            "a\x00b",
            "a" + _HIGH + "b",
            "a" + _LOW + "b",
            "a" + _PAIR + "b",
            "a\x00" + _PAIR + "\U0001f600\x00b",
            "line\none\ttwo\r\x00three\ufffd",
        ],
        ids=[
            "nul",
            "high",
            "low",
            "pair",
            "mixed",
            "whitespace-and-replacement",
        ],
    )
    def test_the_result_is_a_storable_string(self, text: str) -> None:
        out = strip_unstorable(text)
        assert _storable(out), "the result still holds an unstorable scalar"
        # It also round-trips through the JSON text encoding a jsonb parameter
        # travels in, and no escaped NUL remains inside the encoded string.
        encoded = json.dumps(out)
        assert "\\u0000" not in encoded
        assert json.loads(encoded) == out

    def test_output_is_idempotent_and_borrows_on_the_second_call(self) -> None:
        once = strip_unstorable("\x00a" + _HIGH + "b\x00")
        assert once == "ab"
        assert strip_unstorable(once) is once

    def test_clean_input_keeps_object_identity(self) -> None:
        for text in ["", "plain text", "a\nb\tc\x01d\x7fe\ufffd", "\U0001f600"]:
            assert strip_unstorable(text) is text, repr(text)


class TestPropertyParity:
    @given(text=_TEXT)
    @settings(max_examples=300)
    def test_the_output_is_the_input_without_its_nuls(self, text: str) -> None:
        # A surrogate-free corpus (hypothesis's default text strategy), so the
        # independent reference is exactly "delete U+0000".
        assert strip_unstorable(text) == text.replace("\x00", "")

    @given(text=_TEXT)
    @settings(max_examples=200)
    def test_a_clean_input_is_the_same_object(self, text: str) -> None:
        if "\x00" not in text:
            assert strip_unstorable(text) is text

    @given(text=st.text(alphabet=st.characters(exclude_categories=("Cs",)), max_size=200))
    @settings(max_examples=200)
    def test_the_output_is_always_storable(self, text: str) -> None:
        assert _storable(strip_unstorable(text))


class TestArgumentBoundary:
    def test_non_str_argument_is_refused(self) -> None:
        for invalid in (b"bytes", 1, None, ["list"]):
            with pytest.raises(TypeError):
                strip_unstorable(invalid)  # type: ignore[arg-type]

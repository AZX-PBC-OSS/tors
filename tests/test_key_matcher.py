"""The compiled key matcher's own contract: the queries every surface answers,
the shared cross-surface parity matrix, and the registration count a caller
reads off a compiled matcher.

The redactor's rules and scan behaviour live in ``tests/test_redactor_rules.py``
and ``tests/test_redactor_scan_methods.py``; a
``kv`` rule's key lookup is the same engine, so its parity cases live with the
rules.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

import tors

# The shared cross-surface parity matrix: one canonical JSON document of
# portable spec documents, query keys, and expected outcomes, consumed
# unchanged by the Rust core tests, the WASM Rust tests, and the built
# package's JS tests. Each suite maps a document onto its own constructor and
# asserts the same observable answer.
KEY_MATCHER_PARITY = json.loads(
    (Path(__file__).parent / "key_matcher_parity.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("case", KEY_MATCHER_PARITY["matches"], ids=lambda case: case["name"])
def test_key_matcher_matches_the_cross_surface_parity_matrix(case: dict) -> None:
    matcher = tors.CompiledKeyMatcher(**case["spec"])
    for query in case["queries"]:
        expected = query["match"]
        assert matcher.matching_key(query["key"]) == expected, case["name"]
        sensitive = matcher.is_sensitive(query["key"])
        assert sensitive is (expected is not None), case["name"]


@pytest.mark.parametrize("case", KEY_MATCHER_PARITY["refusals"], ids=lambda case: case["name"])
def test_key_matcher_refuses_the_cross_surface_parity_matrix(case: dict) -> None:
    with pytest.raises(ValueError) as exc:
        tors.CompiledKeyMatcher(**case["spec"])
    assert getattr(exc.value, "kind", None) == "refused", case["name"]


@pytest.mark.parametrize("case", KEY_MATCHER_PARITY["limits"], ids=lambda case: case["name"])
def test_key_matcher_limits_match_the_cross_surface_parity_matrix(case: dict) -> None:
    """The capped cases pin the same two answers on every surface: the cap's
    scalar count, both policies, and the refusal kind (spelled
    ``{"refused": "input_limit_exceeded"}`` in the shared document)."""
    matcher = tors.CompiledKeyMatcher(**case["spec"])
    for query in case["queries"]:
        label = (case["name"], query["key"])
        matching = query["matching_key"]
        if isinstance(matching, dict):
            with pytest.raises(ValueError) as exc:
                matcher.matching_key(query["key"])
            assert getattr(exc.value, "kind", None) == matching["refused"], label
        else:
            assert matcher.matching_key(query["key"]) == matching, label

        sensitive = query["is_sensitive"]
        if isinstance(sensitive, dict):
            with pytest.raises(ValueError) as exc:
                matcher.is_sensitive(query["key"])
            assert getattr(exc.value, "kind", None) == sensitive["refused"], label
        else:
            assert matcher.is_sensitive(query["key"]) is sensitive, label


def test_max_input_chars_caps_both_queries_and_keeps_matching_key_closed() -> None:
    """Under ``"throw"`` both queries refuse past the cap; under ``"match"``
    only ``is_sensitive`` fails closed, because a matched key name cannot be
    fabricated from a text that was never examined."""
    throwing = tors.CompiledKeyMatcher(["token"], max_input_chars=5)
    assert throwing.matching_key("token") == "token"
    assert throwing.is_sensitive("token") is True

    for call in (throwing.matching_key, throwing.is_sensitive):
        with pytest.raises(ValueError, match="max_input_chars") as error:
            call("x.token")
        assert getattr(error.value, "kind", None) == "input_limit_exceeded"

    matching = tors.CompiledKeyMatcher(["token"], max_input_chars=5, on_limit_exceeded="match")
    assert matching.is_sensitive("x.token") is True
    with pytest.raises(ValueError, match="max_input_chars") as error:
        matching.matching_key("x.token")
    assert getattr(error.value, "kind", None) == "input_limit_exceeded"
    # Inside the cap the policy changes nothing.
    assert matching.matching_key("token") == "token"
    assert matching.is_sensitive("nope") is False


def test_the_cap_counts_a_lone_surrogate_and_an_astral_scalar_as_one() -> None:
    two = tors.CompiledKeyMatcher(["token"], max_input_chars=2)
    # Python counts each explicit surrogate code point, even a high+low pair;
    # an actual astral character is one code point.
    for text in ("\ud800\ud800", "\ud83c\udf89"):
        assert two.is_sensitive(text) is False
        assert two.matching_key(text) is None
    assert two.is_sensitive("\U0001f389\U0001f389") is False  # two astral scalars

    one = tors.CompiledKeyMatcher(["token"], max_input_chars=1)
    for text in ("\ud800\ud800", "\ud83c\udf89"):
        for call in (one.matching_key, one.is_sensitive):
            with pytest.raises(ValueError) as error:
                call(text)
            assert getattr(error.value, "kind", None) == "input_limit_exceeded"

    matching = tors.CompiledKeyMatcher(
        ["token"], max_input_chars=1, on_limit_exceeded="match"
    )
    assert matching.is_sensitive("\ud800\ud800") is True
    with pytest.raises(ValueError) as error:
        matching.matching_key("\ud800\ud800")
    assert getattr(error.value, "kind", None) == "input_limit_exceeded"


def test_key_matcher_refuses_an_invalid_limit_configuration() -> None:
    for policy in ("redact", "Match", ""):
        with pytest.raises(ValueError, match="on_limit_exceeded must be one of") as error:
            tors.CompiledKeyMatcher(["token"], on_limit_exceeded=policy)
        assert getattr(error.value, "kind", None) == "refused"

    with pytest.raises(ValueError, match="must be an int, not bool") as error:
        tors.CompiledKeyMatcher(["token"], max_input_chars=True)
    assert getattr(error.value, "kind", None) == "refused"
    for value in (-1, 2**32, 2**100):
        with pytest.raises(ValueError) as error:
            tors.CompiledKeyMatcher(["token"], max_input_chars=value)
        assert getattr(error.value, "kind", None) == "refused"
    tors.CompiledKeyMatcher(["token"], max_input_chars=2**32 - 1)
    with pytest.raises(TypeError):
        tors.CompiledKeyMatcher(["token"], max_input_chars="5")
    with pytest.raises(TypeError):
        tors.CompiledKeyMatcher(["token"], on_limit_exceeded=1)  # type: ignore[arg-type]
    with pytest.raises(UnicodeEncodeError):
        tors.CompiledKeyMatcher(["token"], on_limit_exceeded="\ud800")


def test_the_cap_ignores_a_str_subclass_len_override() -> None:
    class _ShortLenStr(str):
        def __len__(self) -> int:
            return 1

    oversized = _ShortLenStr("x.token")
    assert len(oversized) == 1

    throwing = tors.CompiledKeyMatcher(["token"], max_input_chars=4)
    for call in (throwing.matching_key, throwing.is_sensitive):
        with pytest.raises(ValueError, match="max_input_chars") as error:
            call(oversized)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded"

    matching = tors.CompiledKeyMatcher(["token"], max_input_chars=4, on_limit_exceeded="match")
    assert matching.is_sensitive(oversized) is True
    with pytest.raises(ValueError) as error:
        matching.matching_key(oversized)
    assert getattr(error.value, "kind", None) == "input_limit_exceeded"


def test_max_input_chars_short_circuits_before_utf8_materialization() -> None:
    """An oversized key is refused without materialising its UTF-8 copy: the
    cap reads the ``str``'s own code-point count first. ``sys.getsizeof`` is
    the witness (CPython, the only supported implementation, materialises that
    buffer lazily on the first borrow), and the positive control below proves
    the measurement is sensitive to it."""
    text = "é" * 100_000
    before = sys.getsizeof(text)

    throwing = tors.CompiledKeyMatcher(["token"], max_input_chars=8)
    for call in (throwing.matching_key, throwing.is_sensitive):
        with pytest.raises(ValueError, match="max_input_chars") as error:
            call(text)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded"
        assert sys.getsizeof(text) == before

    matching = tors.CompiledKeyMatcher(["token"], max_input_chars=8, on_limit_exceeded="match")
    assert matching.is_sensitive(text) is True
    assert sys.getsizeof(text) == before
    with pytest.raises(ValueError) as error:
        matching.matching_key(text)
    assert getattr(error.value, "kind", None) == "input_limit_exceeded"
    assert sys.getsizeof(text) == before

    # Positive control: an in-cap query crosses the UTF-8 borrow and
    # materializes CPython's lazy buffer on an identical compact string.
    control = "é" * 100_000
    assert tors.CompiledKeyMatcher(["token"]).is_sensitive(control) is False
    assert sys.getsizeof(control) > before + 100_000


def test_key_matcher_len_counts_every_registration() -> None:
    """``len`` is the registration count, like every other ``Compiled*``:
    duplicates inside one list and the same spelling across ``keys`` and
    ``exact_keys`` both count, so the number describes the spec the caller
    wrote rather than the automaton compiled from it."""
    assert len(tors.CompiledKeyMatcher(["api", "api", "token"])) == 3
    assert len(tors.CompiledKeyMatcher(["token"], exact_keys=["token", "auth"])) == 3
    assert len(tors.CompiledKeyMatcher(["API", "api"], case_insensitive=True)) == 2

    # A key matcher cannot be empty (compilation refuses one with no keys at
    # all), so `len` is always positive on a compiled handle.
    matcher = tors.CompiledKeyMatcher(["only"])
    assert len(matcher) == 1
    assert bool(matcher) is True


def test_key_matcher_repr_names_no_registered_key() -> None:
    """A repr is the one string a log line, a traceback, or a REPL echo can
    carry out of a process configured with sensitive vocabulary, so it reports
    the count and nothing else: the exact spelling below is the contract, and
    any registered key appearing in it fails here."""
    matcher = tors.CompiledKeyMatcher(["authorization", "api_key"], exact_keys=["cookie"])
    assert repr(matcher) == "CompiledKeyMatcher(3 keys)"

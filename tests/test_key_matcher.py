"""The compiled key matcher's own contract: the queries every surface answers,
the shared cross-surface parity matrix, and the registration count a caller
reads off a compiled matcher.

The redactor's rules and scan behaviour live in ``tests/test_redactor.py``; a
``kv`` rule's key lookup is the same engine, so its parity cases live with the
rules.
"""

from __future__ import annotations

import json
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

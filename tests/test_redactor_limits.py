"""Input limits and the overflow policy.

Pinned by observable output: ``max_input_chars`` counting Unicode scalars
and enforced by every scan method, ignoring a ``str`` subclass ``__len__``
override, short-circuiting before UTF-8 materialization, the overflow policy
applied across every scan shape, fail-closed span-limit routing without
fabricated reports, argument refusals surviving the overflow policy, object
identity for an equal input, compile-time validation of the input-limit
options, and the portable limits spec matching the Python observations.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

import tors

# --- input limits and the overflow policy ----------------------------------


def test_max_input_chars_counts_unicode_scalars() -> None:
    # A rule-free redactor is still an input: the cap cannot depend on rules.
    redactor = tors.CompiledRedactor([], max_input_chars=3)
    for text in ["abc", "ééé", "\U0001f600\U0001f600\U0001f600", "\ud800\ud800\ud800"]:
        assert redactor.contains(text) is False, text
        assert len(redactor.scrub(text)) == len(text), text
    for text in ["abcd", "éééé", "\U0001f600" * 4, "\ud800" * 4]:
        with pytest.raises(ValueError, match="max_input_chars") as error:
            redactor.scrub(text)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded", text
    # Zero is a real cap: the empty text fits, one scalar does not.
    zero = tors.CompiledRedactor([], max_input_chars=0)
    assert zero.scrub("") == ""
    with pytest.raises(ValueError) as zero_error:
        zero.contains("a")
    assert getattr(zero_error.value, "kind", None) == "input_limit_exceeded"


def test_every_scan_method_enforces_max_input_chars() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4)], max_input_chars=7
    )
    text = "sk-abc12345"
    assert redactor.scrub("sk-abcd") == "***"
    for entry_point in [
        redactor.scrub,
        redactor.contains,
        redactor.find_spans,
        redactor.scrub_report,
        redactor.scrub_folded,
        redactor.contains_folded,
        redactor.find_spans_folded,
    ]:
        with pytest.raises(ValueError, match="max_input_chars") as error:
            entry_point(text)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded"
    # The guard reads the `str`'s own length, so an oversized input holding
    # lone surrogates or astral scalars is refused the same way — never by the
    # surrogate-safe boundary's `UnicodeEncodeError`, and never after the
    # neutralized copy of it was built.
    for oversized in ["\ud800" * 10, "\U0001f600" * 10]:
        for entry_point in (redactor.scrub, redactor.find_spans):
            with pytest.raises(ValueError) as error:
                entry_point(oversized)
            assert getattr(error.value, "kind", None) == "input_limit_exceeded"


def test_max_input_chars_ignores_a_str_subclass_len_override() -> None:
    class _ShortLenStr(str):
        def __len__(self) -> int:
            return 1

    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4)], max_input_chars=4
    )
    oversized = _ShortLenStr("sk-abc12345")
    assert len(oversized) == 1
    for entry_point in (
        redactor.scrub,
        redactor.contains,
        redactor.find_spans,
        redactor.scrub_report,
        redactor.scrub_folded,
        redactor.contains_folded,
        redactor.find_spans_folded,
    ):
        with pytest.raises(ValueError, match="max_input_chars") as error:
            entry_point(oversized)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded"


def test_max_input_chars_short_circuits_before_utf8_materialization() -> None:
    if sys.implementation.name != "cpython":
        pytest.skip("requires CPython compact-str lazy UTF-8 cache")

    s = "é" * 100_000
    before = sys.getsizeof(s)

    throw_redactor = tors.CompiledRedactor([], max_input_chars=8, on_limit_exceeded="throw")
    for entry_point in (
        throw_redactor.scrub,
        throw_redactor.contains,
        throw_redactor.find_spans,
        throw_redactor.scrub_report,
        throw_redactor.scrub_folded,
        throw_redactor.contains_folded,
        throw_redactor.find_spans_folded,
    ):
        with pytest.raises(ValueError, match="max_input_chars") as error:
            entry_point(s)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded"
        assert sys.getsizeof(s) == before

    redact_redactor = tors.CompiledRedactor([], max_input_chars=8, on_limit_exceeded="redact")
    assert redact_redactor.scrub(s) == "***"
    assert sys.getsizeof(s) == before
    assert redact_redactor.scrub_folded(s) == "***"
    assert sys.getsizeof(s) == before
    assert redact_redactor.contains(s) is True
    assert sys.getsizeof(s) == before
    assert redact_redactor.contains_folded(s) is True
    assert sys.getsizeof(s) == before
    for entry_point in (
        redact_redactor.find_spans,
        redact_redactor.scrub_report,
        redact_redactor.find_spans_folded,
    ):
        with pytest.raises(ValueError, match="max_input_chars") as error:
            entry_point(s)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded"
        assert sys.getsizeof(s) == before

    # Positive control: crossing into the Rust UTF-8 borrow materializes CPython's
    # lazy UTF-8 buffer on an identical compact Latin-1 string.
    control = "é" * 100_000
    assert tors.CompiledRedactor([]).scrub(control) is control
    assert sys.getsizeof(control) > before + 100_000


def test_rule_free_redactor_applies_overflow_policy_to_every_scan_shape() -> None:
    redactor = tors.CompiledRedactor(
        [],
        max_input_chars=1,
        on_limit_exceeded="redact",
        overflow_replacement="[overflow]",
    )
    oversized = "\ud800\ud800"
    assert redactor.scrub(oversized) == "[overflow]"
    assert redactor.scrub_folded(oversized) == "[overflow]"
    assert redactor.contains(oversized) is True
    assert redactor.contains_folded(oversized) is True
    for entry_point in (redactor.find_spans, redactor.scrub_report, redactor.find_spans_folded):
        with pytest.raises(ValueError, match="max_input_chars") as error:
            entry_point(oversized)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded"


def test_overflow_policy_answers_fail_closed() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4)],
        default_replace="[redacted]",
        max_input_chars=7,
        on_limit_exceeded="redact",
        overflow_replacement="[overflow]",
    )
    over = "sk-abc12345"
    # The unread text answers the configured overflow replacement, which is
    # never a rule's own replacement.
    assert redactor.scrub(over) == "[overflow]"
    assert redactor.scrub_folded(over) == "[overflow]"
    assert redactor.contains(over) is True
    assert redactor.contains_folded(over) is True
    for entry_point in (redactor.find_spans, redactor.scrub_report, redactor.find_spans_folded):
        with pytest.raises(ValueError) as error:
            entry_point(over)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded"
    # Within the cap the compiled policy changes nothing.
    assert redactor.scrub("sk-abcd") == "[redacted]"
    assert redactor.contains("sk-abcd") is True
    # Omitted, the overflow replacement is the "***" literal, even when the
    # rule replacement is customized.
    defaulted = tors.CompiledRedactor(
        [], default_replace="[default]", max_input_chars=1, on_limit_exceeded="redact"
    )
    assert defaulted.scrub("ab") == "***"
    assert defaulted.scrub_folded("ab") == "***"


def test_span_limit_uses_overflow_policy_without_fabricating_reports() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4)],
        max_spans=1,
        on_limit_exceeded="redact",
        overflow_replacement="[overflow]",
    )
    text = "sk-abc12345 and sk-def67890"
    assert redactor.scrub(text) == "[overflow]"
    assert redactor.scrub_folded(text) == "[overflow]"
    with pytest.raises(ValueError, match="max_spans") as report_error:
        redactor.scrub_report(text)
    assert getattr(report_error.value, "kind", None) == "span_limit_exceeded"
    for resolve_overlaps in (True, False):
        for entry_point in (redactor.find_spans, redactor.find_spans_folded):
            with pytest.raises(ValueError, match="max_spans") as error:
                entry_point(text, resolve_overlaps=resolve_overlaps)
            assert getattr(error.value, "kind", None) == "span_limit_exceeded"


def test_overflow_policy_does_not_swallow_argument_refusals() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4)],
        max_input_chars=7,
        on_limit_exceeded="redact",
    )
    over = "sk-abc12345"
    # An incoherent fold option is a bad argument, never an overflow: it
    # refuses even though the text is oversized and the policy answers.
    for entry_point in (
        redactor.scrub_folded,
        redactor.contains_folded,
        redactor.find_spans_folded,
    ):
        with pytest.raises(ValueError, match="fold_fullstop") as error:
            entry_point(over, mode="ascii_printable", fold_fullstop=True)
        assert getattr(error.value, "kind", None) == "refused"
        with pytest.raises(ValueError, match="mode") as mode_error:
            entry_point(over, mode="nope")
        assert getattr(mode_error.value, "kind", None) == "refused"
        with pytest.raises(ValueError, match="max_chars") as max_chars_error:
            entry_point(over, max_chars=-1)
        assert getattr(max_chars_error.value, "kind", None) == "refused"
    # The input cap is checked before any fold runs, so an oversized input
    # answers the policy rather than a `max_chars` the fold never reached.
    assert redactor.scrub_folded(over, max_chars=2) == "***"
    # A valid `max_chars` on an oversized REPORT still refuses: reports are
    # never fabricated, whatever the policy.
    with pytest.raises(ValueError) as report_error:
        redactor.find_spans_folded(over, max_chars=2)
    assert getattr(report_error.value, "kind", None) == "input_limit_exceeded"
    # Within the cap, a fold that cannot complete is a limit overflow too:
    # the scrub answers the policy's replacement, while the report refuses.
    assert redactor.scrub_folded("sk-abcd", max_chars=2) == "***"
    with pytest.raises(ValueError, match="max_chars") as char_error:
        redactor.find_spans_folded("sk-abcd", max_chars=2)
    assert getattr(char_error.value, "kind", None) == "char_limit_exceeded"


def test_overflow_replacement_keeps_object_identity_for_an_equal_input() -> None:
    redactor = tors.CompiledRedactor(
        [],
        max_input_chars=2,
        on_limit_exceeded="redact",
        overflow_replacement="abcd",
    )
    text = "abcd"
    assert redactor.scrub(text) is text
    assert redactor.scrub_folded(text) is text
    # A surrogate-bearing input never comes back as the argument, even when
    # its 1:1-neutralized form is exactly the replacement.
    surrogate_bearing = "\ud800" * 4
    neutralized_redactor = tors.CompiledRedactor(
        [],
        max_input_chars=2,
        on_limit_exceeded="redact",
        overflow_replacement="\ufffd" * 4,
    )
    neutralized = neutralized_redactor.scrub(surrogate_bearing)
    assert neutralized == "\ufffd" * 4
    assert neutralized is not surrogate_bearing
    neutralized_folded = neutralized_redactor.scrub_folded(surrogate_bearing)
    assert neutralized_folded == "\ufffd" * 4
    assert neutralized_folded is not surrogate_bearing


def test_input_limit_options_are_validated_at_construction() -> None:
    rule = [tors.Rule.prefix("sk", ["sk-"], min_tail=4)]
    for value in (-1, 2**100):
        with pytest.raises(ValueError, match="max_input_chars") as error:
            tors.CompiledRedactor(rule, max_input_chars=value)
        assert getattr(error.value, "kind", None) == "refused"
    with pytest.raises(ValueError, match="max_input_chars") as bool_error:
        tors.CompiledRedactor(rule, max_input_chars=True)
    assert getattr(bool_error.value, "kind", None) == "refused"

    with pytest.raises(ValueError, match="on_limit_exceeded") as unknown:
        # Deliberately outside the Literal alias: the refusal is the behaviour.
        tors.CompiledRedactor(rule, on_limit_exceeded="nope")  # type: ignore[arg-type]
    assert getattr(unknown.value, "kind", None) == "refused"
    with pytest.raises(TypeError):
        tors.CompiledRedactor(rule, on_limit_exceeded=1)  # type: ignore[arg-type]

    # A replacement under the throw policy has no meaning, so it refuses
    # rather than silently dropping either half of the configuration.
    with pytest.raises(ValueError, match="overflow_replacement") as orphan:
        tors.CompiledRedactor(rule, overflow_replacement="[overflow]")
    assert getattr(orphan.value, "kind", None) == "refused"

    # Config text stays strict: a lone surrogate is the boundary's own
    # UnicodeEncodeError, exactly as every other config string here.
    for kwargs in [
        {"on_limit_exceeded": "\ud800"},
        {"on_limit_exceeded": "redact", "overflow_replacement": "\ud800"},
    ]:
        with pytest.raises(UnicodeEncodeError):
            tors.CompiledRedactor(rule, **kwargs)

    # The accepted spellings, including an explicit throw plus no replacement.
    tors.CompiledRedactor(rule, on_limit_exceeded="throw", overflow_replacement=None)
    tors.CompiledRedactor(rule, on_limit_exceeded="redact", max_input_chars=0)


def test_portable_limits_spec_matches_python_observations() -> None:
    """The shared portable document's pinned observations hold on this surface.

    ``tests/fixtures/redactor-portable-spec.json`` is one JSON spec plus the
    answers every surface must reproduce for it: the Python surface compiles
    it here, and the tors-wasm and ``@azx-pbc/tors`` suites compile the same
    document through ``from_json``, so a divergence between the three fails
    on the surface that drifted rather than passing a per-surface golden.
    """
    portable = json.loads(
        (Path(__file__).parent / "fixtures" / "redactor-portable-spec.json").read_text(
            encoding="utf-8"
        )
    )
    spec = portable["spec"]
    mode = portable["fold_mode"]
    redactor = tors.CompiledRedactor(
        spec["rules"],
        max_input_chars=spec["max_input_chars"],
        on_limit_exceeded=spec["on_limit_exceeded"],
        overflow_replacement=spec["overflow_replacement"],
    )
    for case in portable["within_cap"]:
        text = case["text"]
        assert redactor.scrub(text) == case["scrub"], case["name"]
        assert redactor.scrub_folded(text, mode=mode) == case["scrub_folded"], case["name"]
        assert redactor.contains(text) == case["contains"], case["name"]
        assert redactor.contains_folded(text, mode=mode) == case["contains_folded"], case["name"]
        assert redactor.find_spans(text) == case["spans"], case["name"]
        assert redactor.find_spans_folded(text, mode=mode) == case["folded_spans"], case["name"]
        report = redactor.scrub_report(text)
        assert report["text"] == case["scrub"], case["name"]
        assert report["spans"] == case["spans"], case["name"]
        assert redactor.matched_labels(text) == case["labels"], case["name"]
        assert (
            redactor.matched_labels_folded(text, mode=mode) == case["labels_folded"]
        ), case["name"]

    # A limit overflow is the compiled policy's answer for scrubs and the fire
    # predicate, and an unconditional refusal for every report.
    replacement = spec["overflow_replacement"]
    for case in portable["over_cap"]:
        text = case["text"]
        assert redactor.scrub(text) == replacement, case["name"]
        assert redactor.scrub_folded(text, mode=mode) == replacement, case["name"]
        assert redactor.contains(text) is True, case["name"]
        assert redactor.contains_folded(text, mode=mode) is True, case["name"]
        for report in (
            redactor.find_spans,
            redactor.scrub_report,
            redactor.find_spans_folded,
            redactor.matched_labels,
            lambda text: redactor.matched_labels_folded(text, mode=mode),
        ):
            with pytest.raises(ValueError) as error:
                report(text)
            assert getattr(error.value, "kind", None) == "input_limit_exceeded", case["name"]



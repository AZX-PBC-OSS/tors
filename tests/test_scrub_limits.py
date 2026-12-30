"""The standalone scrubbers' input-limit contract, pinned once across every
surface that shares it: ``scrub_log_text``, ``scrub_pii``, ``scrub_secrets``,
and the two report twins (``scrub_pii_report``, ``scrub_secrets_report``),
sync and ``tors.aio``.

The five entry points take the same limit vocabulary as ``CompiledRedactor``,
from the same Rust module and the same Python boundary (``src/limit_impl.rs``,
``src/py/_limit.rs``), so this gate drives them as one surface rather than
triplicating the matrix in three per-function files. What it pins:

- an absent ``max_input_chars`` is exactly the unbounded call, so every
  existing caller keeps its result byte for byte;
- the cap counts Unicode scalar values (a lone surrogate and an astral scalar
  each count one), is inclusive, and is enforced even for an empty rule
  selection, which is the identity lane and would otherwise echo the text
  back;
- ``on_limit_exceeded="throw"`` refuses with ``ValueError`` carrying
  ``.kind == "input_limit_exceeded"``, ``"redact"`` answers
  ``overflow_replacement`` (default ``"***"``) without the argument ever being
  borrowed, and both report twins always refuse, because a report cannot be
  fabricated from a text no scan examined;
- the boundary's precedence: the rule selection and the limit options are
  validated before the cap, so a bad argument is never reported as an
  overflow;
- the refusal happens from the ``str``'s own code-point count, before CPython
  materializes its UTF-8 buffer.
"""

from __future__ import annotations

import asyncio
import sys

import pytest

import tors
import tors.aio

# One text per surface, each carrying the material that surface redacts, so a
# within-cap call proves the cap does not disturb a real match.
LOG_TEXT = "postgres://worker:S3cr3t@db/prod?password=fallback"
PII_TEXT = "contact ana@example.com about card 4111111111111111"
SECRET_TEXT = "token AKIAABCDEFGHIJKLMNOP"

SCRUBS = {
    "scrub_log_text": (
        lambda text, rules=None, **kwargs: tors.scrub_log_text(text, rules, **kwargs),
        LOG_TEXT,
    ),
    "scrub_pii": (
        lambda text, rules=None, **kwargs: tors.scrub_pii(text, rules, **kwargs),
        PII_TEXT,
    ),
    "scrub_secrets": (
        lambda text, rules=None, **kwargs: tors.scrub_secrets(text, rules, **kwargs),
        SECRET_TEXT,
    ),
}

REPORTS = {
    "scrub_pii_report": (
        lambda text, rules=None, **kwargs: tors.scrub_pii_report(text, rules, **kwargs),
        PII_TEXT,
    ),
    "scrub_secrets_report": (
        lambda text, rules=None, **kwargs: tors.scrub_secrets_report(text, rules, **kwargs),
        SECRET_TEXT,
    ),
}

SURFACES = {name: scrub for name, (scrub, _) in SCRUBS.items()}
SURFACE_TEXT = {name: text for name, (_, text) in SCRUBS.items()}
CAPPED_SURFACES = {name: scrub for name, (scrub, _) in (SCRUBS | REPORTS).items()}


@pytest.mark.parametrize("name", list(SURFACES))
def test_an_absent_cap_is_exactly_the_unbounded_call(name: str) -> None:
    scrub = SURFACES[name]
    text = SURFACE_TEXT[name]
    assert scrub(text, max_input_chars=None) == scrub(text)
    # The identity lane keeps its object identity too: the cap adds no copy.
    clean = "ordinary text with nothing to redact"
    assert scrub(clean, max_input_chars=None) is clean


@pytest.mark.parametrize("name", list(SURFACES))
def test_a_cap_the_text_fits_is_the_unbounded_result(name: str) -> None:
    scrub = SURFACES[name]
    text = SURFACE_TEXT[name]
    assert scrub(text) != text, "the fixture must make its surface fire"
    assert scrub(text, max_input_chars=len(text)) == scrub(text)


@pytest.mark.parametrize("name", list(SURFACES))
@pytest.mark.parametrize(
    ("text", "scalars"),
    [
        ("éééé", 4),
        ("\U0001f600" * 4, 4),
        ("\ud800\ud800\ud800\ud800", 4),
        ("日本語です", 5),
    ],
    ids=["latin1", "astral", "lone-surrogates", "bmp-multibyte"],
)
def test_the_cap_counts_unicode_scalar_values_inclusively(
    name: str, text: str, scalars: int
) -> None:
    # An empty selection is the identity lane: the cap must still bound it, so
    # nothing here depends on a rule firing.
    scrub = SURFACES[name]
    assert scrub(text, [], max_input_chars=scalars) == scrub(text, [])
    with pytest.raises(ValueError, match="max_input_chars") as error:
        scrub(text, [], max_input_chars=scalars - 1)
    assert getattr(error.value, "kind", None) == "input_limit_exceeded"
    assert str(error.value) == (
        f"max_input_chars exceeded: more than {scalars - 1} characters"
    )


@pytest.mark.parametrize("name", list(CAPPED_SURFACES))
def test_a_str_subclass_with_a_lying_len_is_still_refused_by_its_scalar_count(
    name: str,
) -> None:
    class _ShortLenStr(str):
        def __len__(self) -> int:
            return 1

    scrub = CAPPED_SURFACES[name]
    oversized = _ShortLenStr("abcdefgh")
    assert len(oversized) == 1
    with pytest.raises(ValueError, match="max_input_chars") as error:
        scrub(oversized, max_input_chars=4)
    assert getattr(error.value, "kind", None) == "input_limit_exceeded"


@pytest.mark.parametrize("name", list(SURFACES))
def test_zero_is_a_real_cap(name: str) -> None:
    scrub = SURFACES[name]
    assert scrub("", max_input_chars=0) == ""
    with pytest.raises(ValueError) as error:
        scrub("a", max_input_chars=0)
    assert getattr(error.value, "kind", None) == "input_limit_exceeded"


@pytest.mark.parametrize("name", list(SURFACES))
def test_the_redact_policy_answers_owned_and_never_the_argument(name: str) -> None:
    scrub = SURFACES[name]
    text = SURFACE_TEXT[name]
    over = len(text) - 1
    out = scrub(text, max_input_chars=over, on_limit_exceeded="redact")
    assert out == "***"
    assert out is not text, "an unread input must never come back as the argument"
    assert scrub(
        text,
        max_input_chars=over,
        on_limit_exceeded="redact",
        overflow_replacement="[too long]",
    ) == "[too long]"
    # Unlike CompiledRedactor's value-equality lane, an unread standalone
    # input never comes back even when the configured replacement equals it.
    equal = "abcd"
    out = scrub(
        equal,
        [],
        max_input_chars=2,
        on_limit_exceeded="redact",
        overflow_replacement=equal,
    )
    assert out == equal
    assert out is not equal


@pytest.mark.parametrize("name", list(SURFACES))
def test_a_redacted_overflow_does_not_leak_a_fragment(name: str) -> None:
    # Fail closed: the answer is the replacement alone, never a partly
    # scanned prefix (a truncated scan would leave credential material).
    scrub = SURFACES[name]
    text = SURFACE_TEXT[name]
    for start in range(0, len(text) - 1):
        out = scrub(text[start:], max_input_chars=1, on_limit_exceeded="redact")
        assert out == "***", text[start:]


@pytest.mark.parametrize("name", list(REPORTS))
def test_a_report_always_refuses_an_oversized_input(name: str) -> None:
    report, text = REPORTS[name]
    assert report(text, max_input_chars=len(text)) == report(text)
    with pytest.raises(ValueError) as error:
        report(text, max_input_chars=len(text) - 1)
    assert getattr(error.value, "kind", None) == "input_limit_exceeded"
    # A report has no overflow answer to configure: the cap is all it takes,
    # and an unknown keyword is refused rather than silently ignored.
    with pytest.raises(TypeError):
        report(text, max_input_chars=1, on_limit_exceeded="redact")  # type: ignore[call-arg]


@pytest.mark.parametrize("name", list(CAPPED_SURFACES))
@pytest.mark.parametrize("cap", [1, -1], ids=["overflow", "invalid-cap"])
def test_the_rule_selection_is_refused_before_the_cap(name: str, cap: int) -> None:
    scrub = CAPPED_SURFACES[name]
    with pytest.raises(ValueError, match="rules") as error:
        scrub("x" * 50, ["__no_such_rule__"], max_input_chars=cap)
    # The typo is the answer, not the limit: a caller who misnamed a rule must
    # never be told its text is too long or its cap invalid.
    assert "input_limit_exceeded" not in str(error.value)
    assert "max_input_chars" not in str(error.value)
    assert getattr(error.value, "kind", None) in (None, "refused")


@pytest.mark.parametrize("name", list(CAPPED_SURFACES))
def test_a_cap_of_the_wrong_type_is_refused_before_rule_validation(name: str) -> None:
    scrub = CAPPED_SURFACES[name]
    with pytest.raises(TypeError, match="max_input_chars"):
        scrub("text", ["__no_such_rule__"], max_input_chars="8")  # type: ignore[arg-type]


@pytest.mark.parametrize("name", list(SURFACES))
def test_the_limit_options_are_refused_before_the_cap(name: str) -> None:
    scrub = SURFACES[name]
    with pytest.raises(ValueError, match="overflow_replacement requires") as orphan:
        scrub("x" * 50, max_input_chars=1, overflow_replacement="[too long]")
    assert getattr(orphan.value, "kind", None) == "refused"
    with pytest.raises(ValueError, match="on_limit_exceeded") as unknown:
        scrub("x" * 50, max_input_chars=1, on_limit_exceeded="nope")  # type: ignore[arg-type]
    assert getattr(unknown.value, "kind", None) == "refused"


@pytest.mark.parametrize("name", list(CAPPED_SURFACES))
@pytest.mark.parametrize("value", [True, False], ids=["true", "false"])
def test_a_boolean_cap_is_refused_as_a_value_not_a_type(name: str, value: bool) -> None:
    # A bool is an int in Python; treating it as a 0/1 cap would silently cap
    # every call at one scalar, so the boundary classifies it as refused.
    scrub = CAPPED_SURFACES[name]
    with pytest.raises(ValueError, match="max_input_chars must be an int, not bool") as error:
        scrub("x", max_input_chars=value)  # type: ignore[arg-type]
    assert getattr(error.value, "kind", None) == "refused"


@pytest.mark.parametrize("name", list(CAPPED_SURFACES))
@pytest.mark.parametrize("value", [-1, 2**32, 2**64], ids=["negative", "above-u32", "out-of-range"])
def test_an_unusable_cap_is_refused_as_a_value(name: str, value: int) -> None:
    scrub = CAPPED_SURFACES[name]
    with pytest.raises(ValueError, match="max_input_chars") as error:
        scrub("x", max_input_chars=value)
    assert getattr(error.value, "kind", None) == "refused"
    if value == 2**32:
        assert "max_input_chars must be an integer in 0..=4294967295" in str(error.value)


@pytest.mark.parametrize("name", list(CAPPED_SURFACES))
def test_the_cap_ceiling_is_u32_max(name: str) -> None:
    scrub = CAPPED_SURFACES[name]
    assert scrub("x", max_input_chars=2**32 - 1) == scrub("x")


@pytest.mark.parametrize("name", list(CAPPED_SURFACES))
@pytest.mark.parametrize("value", [1.5, "8", []], ids=["float", "str", "list"])
def test_a_cap_of_another_type_is_a_type_error(name: str, value: object) -> None:
    scrub = CAPPED_SURFACES[name]
    with pytest.raises(TypeError):
        scrub("x", max_input_chars=value)  # type: ignore[arg-type]


@pytest.mark.parametrize("name", list(SURFACES))
def test_the_overflow_replacement_has_a_byte_budget(name: str) -> None:
    scrub = SURFACES[name]
    # The budget is UTF-8 bytes, not scalar values: each `é` costs two bytes.
    at_budget = "é" * (32 * 1024)
    assert (
        scrub(
            "short",
            max_input_chars=4,
            on_limit_exceeded="redact",
            overflow_replacement=at_budget,
        )
        == at_budget
    )
    # An unaffordable replacement is a bad argument on every call, cap or no
    # cap: every refused scan would clone it.
    oversized = at_budget + "é"
    for kwargs in (
        {},
        {"max_input_chars": 64},
        {"max_input_chars": 1},
    ):
        with pytest.raises(ValueError, match="budget") as error:
            scrub(
                "short",
                on_limit_exceeded="redact",
                overflow_replacement=oversized,
                **kwargs,
            )
        assert getattr(error.value, "kind", None) == "refused"


@pytest.mark.parametrize("name", list(SURFACES))
def test_the_aio_twin_shares_the_limit_contract(name: str) -> None:
    scrub = SURFACES[name]
    text = SURFACE_TEXT[name]
    twin = getattr(tors.aio, name)
    assert asyncio.run(twin(text, max_input_chars=len(text))) == scrub(
        text, max_input_chars=len(text)
    )
    with pytest.raises(ValueError) as error:
        asyncio.run(twin(text, max_input_chars=1))
    assert getattr(error.value, "kind", None) == "input_limit_exceeded"
    assert (
        asyncio.run(twin(text, max_input_chars=1, on_limit_exceeded="redact")) == "***"
    )


@pytest.mark.parametrize("name", list(REPORTS))
def test_the_aio_report_twin_shares_the_limit_contract(name: str) -> None:
    report, text = REPORTS[name]
    twin = getattr(tors.aio, name)
    assert asyncio.run(twin(text, max_input_chars=len(text))) == report(text)
    with pytest.raises(ValueError) as error:
        asyncio.run(twin(text, max_input_chars=1))
    assert getattr(error.value, "kind", None) == "input_limit_exceeded"


def test_the_cap_short_circuits_before_utf8_materialization() -> None:
    if sys.implementation.name != "cpython":
        pytest.skip("requires CPython compact-str lazy UTF-8 cache")

    text = "é" * 100_000
    before = sys.getsizeof(text)
    for name, scrub in SURFACES.items():
        with pytest.raises(ValueError, match="max_input_chars") as error:
            scrub(text, max_input_chars=8)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded", name
        assert sys.getsizeof(text) == before, name
        assert scrub(text, max_input_chars=8, on_limit_exceeded="redact") == "***", name
        assert sys.getsizeof(text) == before, name
    for name, (report, _) in REPORTS.items():
        with pytest.raises(ValueError) as error:
            report(text, max_input_chars=8)
        assert getattr(error.value, "kind", None) == "input_limit_exceeded", name
        assert sys.getsizeof(text) == before, name

    # Positive control: without a cap the same text crosses into the Rust
    # UTF-8 borrow, which materializes CPython's lazy buffer.
    control = "é" * 100_000
    assert tors.scrub_log_text(control, []) is control
    assert sys.getsizeof(control) > before + 100_000

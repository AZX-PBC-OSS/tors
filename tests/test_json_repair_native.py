"""tors-native behavior pins for the JSON-repair surface.

These tests pin tors's own extensions beyond upstream ``json_repair``: no
upstream parity is asserted here. For context, upstream is ``json_repair``
0.63.4 by Stefano Baccianella (MIT,
https://github.com/mangiucugna/json_repair); tors's divergences from it are
the documented classes in ``design-json-repair-port.md`` §9 and are re-pinned
below as intentional behavior, not parity cases.
"""

from __future__ import annotations

import json
import random
import re
import subprocess
import sys
import time
from collections.abc import Callable
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from loop_harness import assert_bounded, first_clean, min_thread_cpu_ms
from tors import repair_json, repair_json_diagnostics, repair_json_loads

_KEY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"first_name": {"type": "string"}, "age": {"type": "integer"}},
    "required": ["first_name", "age"],
    "additionalProperties": False,
}
_ITEMS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"items": {"type": "array", "items": {"type": "integer"}}},
    "required": ["items"],
    "additionalProperties": False,
}
_COUNT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"count": {"type": "integer"}},
    "required": ["count"],
    "additionalProperties": False,
}
_DATE_SCHEMA: dict[str, Any] = {"type": "string", "format": "date"}
_DATETIME_SCHEMA: dict[str, Any] = {"type": "string", "format": "date-time"}
# 1e-9 ms (1e-12 s) is positive and finite at the Python boundary and rounds to
# Duration::ZERO in budget_from_ms, so deadline checks fire deterministically on
# the first check without racing wall time.
_EXPIRED_DEADLINE_MS = 1e-9
_GENEROUS_DEADLINE_MS = 1e9


class TestFenceIntegration:
    """Fence pre-pass (design §7): one wrapping fence unwraps before repair."""

    def test_backtick_json_fence_unwraps(self) -> None:
        assert repair_json('```json\n{"a": 1}\n```') == '{"a": 1}'

    def test_tilde_json_fence_unwraps(self) -> None:
        assert repair_json("~~~json\n[1, 2]\n~~~") == "[1, 2]"

    def test_four_tick_fence_unwraps(self) -> None:
        # CommonMark §4.5: the closer must run at least as long as the opener.
        assert repair_json('````json\n{"a": 1}\n````') == '{"a": 1}'

    def test_indented_fence_unwraps(self) -> None:
        assert repair_json('  ```json\n  {"a": 1}\n  ```') == '{"a": 1}'

    def test_crlf_fence_content_repairs(self) -> None:
        # The unwrap preserves the CRLF raw span; repair normalizes it away.
        assert repair_json('```json\r\n{"a": 1}\r\n```') == '{"a": 1}'

    def test_prose_before_fence_garbage_skips_to_object(self) -> None:
        # No unwrap (the fence does not span the whole input); the repair
        # parser's garbage-skip reaches the object instead.
        assert repair_json('Here is your JSON:\n```json\n{"a": 1}\n```') == '{"a": 1}'

    def test_two_fenced_blocks_yield_multi_value_list(self) -> None:
        text = '```json\n{"a": 1}\n```\n```json\n{"b": 2}\n```'
        assert repair_json_loads(text) == [{"a": 1}, {"b": 2}]

    def test_fenced_top_level_scalar_is_recovered(self) -> None:
        # §9.4 divergence: json_repair returns "" here because its
        # garbage-skip only reaches containers, while tors's fence pre-pass
        # unwraps first so the strict fast path sees the bare scalar '"hi"'.
        assert repair_json('```json\n"hi"\n```') == '"hi"'


class TestKeyLadder:
    """Key-normalization ladder + fuzzy remap tier (design §6.0–6.1)."""

    @pytest.mark.parametrize("typo", ["First Name", "first-name", "FIRST_NAME", "firstname"])
    def test_normalization_ladder_remaps_case_separator_variants(self, typo: str) -> None:
        value, diags = repair_json_diagnostics(
            json.dumps({typo: "Ada", "age": 30}), schema=_KEY_SCHEMA
        )
        assert value == {"first_name": "Ada", "age": 30}
        remaps = [d for d in diags if d["action"] == "remap_key"]
        assert len(remaps) == 1
        assert remaps[0]["from"] == typo
        assert remaps[0]["to"] == "first_name"

    def test_fuzzy_tier_remaps_close_typo(self) -> None:
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"name": {"type": "string"}, "age": {"type": "integer"}},
            "required": ["name", "age"],
            "additionalProperties": False,
        }
        assert repair_json_loads('{"nam": "Ada", "age": 30}', schema=schema) == {
            "name": "Ada",
            "age": 30,
        }

    def test_ambiguous_key_is_not_remapped(self) -> None:
        # "abcf" is equidistant from "abcd" and "abce": the best score is not
        # unique within the 0.05 margin, so no remap fires and the key stays.
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"abcd": {"type": "string"}, "abce": {"type": "string"}},
        }
        value, diags = repair_json_diagnostics('{"abcf": "x"}', schema=schema)
        assert value == {"abcf": "x"}
        assert all(d["action"] != "remap_key" for d in diags)

    def test_below_threshold_key_is_not_remapped(self) -> None:
        value, diags = repair_json_diagnostics(
            '{"first_name": "Ada", "age": 30, "zzz": 1}', schema=_KEY_SCHEMA
        )
        assert value == {"first_name": "Ada", "age": 30}
        assert all(d["action"] != "remap_key" for d in diags)

    def test_no_remap_when_target_present(self) -> None:
        value, diags = repair_json_diagnostics(
            '{"first_name": "Ada", "First Name": "Bo", "age": 30}',
            schema=_KEY_SCHEMA,
        )
        assert value["first_name"] == "Ada"
        assert all(d["action"] != "remap_key" for d in diags)

    def test_no_remap_when_additional_properties_true(self) -> None:
        # The two-tier split: the mechanical fold tier remaps even on
        # permissive schemas (deterministic match, data would otherwise be
        # stranded on a dead key); the fuzzy tier is a guess and stays
        # gated: "nam" against a permissive, non-required "name" keeps the
        # key and only suggests.
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "additionalProperties": True,
        }
        mechanical, diags = repair_json_diagnostics('{"Na Me": "Ada"}', schema=schema)
        assert mechanical == {"name": "Ada"}
        assert any(d["action"] == "remap_key" for d in diags)
        fuzzy, diags = repair_json_diagnostics('{"nam": "Ada"}', schema=schema)
        assert fuzzy == {"nam": "Ada"}
        assert any(d["action"] == "suggest" for d in diags)
        assert all(d["action"] != "remap_key" for d in diags)

    def test_mechanical_remap_on_valid_json_fast_path(self) -> None:
        # Valid JSON + permissive schema still repairs separator slop: the
        # fast path runs the mechanical key pass before the validity
        # shortcut, so no repair-parser roundtrip is needed to fix it.
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"first_name": {"type": "string"}, "age": {"type": "integer"}},
            "required": ["age"],
        }
        assert repair_json_loads('{"First Name": "Ada", "age": 30}', schema=schema) == {
            "first_name": "Ada",
            "age": 30,
        }
        # And the kebab/spellings family through the same lane.
        assert repair_json_loads('{"first-name": "Ada", "age": 30}', schema=schema) == {
            "first_name": "Ada",
            "age": 30,
        }


class TestEnumSuggestion:
    def test_close_enum_value_suggests_member(self) -> None:
        # The suggestion surfaces where the value survives parsing (inside
        # an object): a top-level bare '"blu"' is dropped to "" by the
        # repair parser's top-level skip (upstream does the same), so the
        # validator's own message raises there instead.
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"color": {"type": "string", "enum": ["blue", "green"]}},
            "required": ["color"],
        }
        with pytest.raises(ValueError, match=re.escape("Did you mean 'blue'?")):
            repair_json_loads('{"color": "blu"}', schema=schema)


class TestDateNormalization:
    """Date/datetime normalization (design §6.3)."""

    @pytest.mark.parametrize(
        ("raw", "want"),
        [
            ("2024/03/15", "2024-03-15"),
            ("March 15, 2024", "2024-03-15"),
            ("15 Mar 2024", "2024-03-15"),
            ("13/04/2024", "2024-04-13"),
        ],
    )
    def test_date_forms_normalize(self, raw: str, want: str) -> None:
        assert repair_json_loads(json.dumps(raw), schema=_DATE_SCHEMA) == want

    def test_slash_date_emits_format_date_diagnostic(self) -> None:
        value, diags = repair_json_diagnostics(json.dumps("2024/03/15"), schema=_DATE_SCHEMA)
        assert value == "2024-03-15"
        assert any(d["action"] == "format_date" for d in diags)

    def test_already_normalized_date_has_no_diagnostic(self) -> None:
        value, diags = repair_json_diagnostics(json.dumps("2024-03-15"), schema=_DATE_SCHEMA)
        assert value == "2024-03-15"
        assert all(d["action"] != "format_date" for d in diags)

    def test_ambiguous_numeric_date_is_unchanged_with_suggest(self) -> None:
        value, diags = repair_json_diagnostics(json.dumps("03/04/2024"), schema=_DATE_SCHEMA)
        assert value == "03/04/2024"
        assert any(d["action"] == "suggest" for d in diags)

    def test_invalid_calendar_date_is_unchanged(self) -> None:
        assert repair_json_loads(json.dumps("2024-02-30"), schema=_DATE_SCHEMA) == "2024-02-30"

    @pytest.mark.parametrize(
        ("raw", "want"),
        [
            ("2024-03-15 14:30", "2024-03-15T14:30:00"),
            # Offset-bearing input normalizes to its utc instant (jiff's
            # rendering): 14:30+05:30 is 09:00Z.
            ("2024-03-15T14:30:00+0530", "2024-03-15T09:00:00Z"),
            ("2024-03-15T14:30:00Z", "2024-03-15T14:30:00Z"),
            ("2024-03-15T14:30:00.123Z", "2024-03-15T14:30:00.123Z"),
        ],
    )
    def test_datetime_forms_normalize(self, raw: str, want: str) -> None:
        assert repair_json_loads(json.dumps(raw), schema=_DATETIME_SCHEMA) == want

    def test_time_format_normalizes(self) -> None:
        # format: time: seconds always present, no offset invented.
        schema: dict[str, Any] = {"type": "string", "format": "time"}
        assert repair_json_loads(json.dumps("14:30"), schema=schema) == "14:30:00"
        assert repair_json_loads(json.dumps("14:30:00"), schema=schema) == "14:30:00"

    def test_uuid_format_lowercases(self) -> None:
        # format: uuid: shape-gated canonical lowercase; non-uuids pass
        # through untouched for validation to judge.
        schema: dict[str, Any] = {"type": "string", "format": "uuid"}
        assert (
            repair_json_loads(json.dumps("A1B2C3D4-0000-1111-2222-333344445555"), schema=schema)
            == "a1b2c3d4-0000-1111-2222-333344445555"
        )
        assert repair_json_loads(json.dumps("not a uuid"), schema=schema) == "not a uuid"


class TestCommaSplit:
    """Comma-split array recovery (design §6.1b)."""

    def test_comma_separated_string_splits_to_typed_array(self) -> None:
        # §9.7 divergence class: upstream raises here, while tors's
        # validation-gated split wins because [1, 2, 3] validates against the
        # items-integer schema.
        assert repair_json_loads('{"items": "1, 2, 3"}', schema=_ITEMS_SCHEMA) == {
            "items": [1, 2, 3]
        }

    def test_comma_free_string_keeps_upstream_wrap_or_raise(self) -> None:
        # No commas, so the split cannot win: whichever the corpus pins
        # (wrap-singleton or raise) stands: accept either without re-pinning
        # the corpus case itself.
        try:
            got = repair_json_loads('{"items": "not json"}', schema=_ITEMS_SCHEMA)
        except ValueError:
            pass
        else:
            assert got == {"items": ["not json"]}


class TestSeparators:
    def test_digit_group_separators_are_stripped_for_integers(self) -> None:
        assert repair_json_loads('{"count": "1,234"}', schema=_COUNT_SCHEMA) == {"count": 1234}
        assert repair_json_loads('{"count": "82_461_110"}', schema=_COUNT_SCHEMA) == {
            "count": 82461110
        }


class TestDiagnosticsShape:
    """Structured-diagnostics contract (design §6.4)."""

    _ACTIONS = frozenset(
        {
            "coerce",
            "fill",
            "insert_default",
            "remap_key",
            "suggest",
            "drop_property",
            "drop_item",
            "unwrap_string",
            "wrap_array",
            "fill_required",
            "format_date",
            "skip_fragment",
            "map_array_to_object",
            "unwrap_root_array",
        }
    )

    def _probes(self) -> list[tuple[str, dict[str, Any]]]:
        suggest_schema: dict[str, Any] = {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "additionalProperties": True,
        }
        return [
            (json.dumps({"First Name": "Ada", "age": 30}), {"schema": _KEY_SCHEMA}),
            (json.dumps("2024/03/15"), {"schema": _DATE_SCHEMA}),
            (json.dumps("03/04/2024"), {"schema": _DATE_SCHEMA}),
            ('{"items": "1, 2, 3"}', {"schema": _ITEMS_SCHEMA}),
            ('{"nam": "Ada"}', {"schema": suggest_schema}),
            ('{"count": "1,234"}', {"schema": _COUNT_SCHEMA}),
        ]

    def test_diagnostic_dicts_carry_all_six_keys(self) -> None:
        for raw, kwargs in self._probes():
            _, diags = repair_json_diagnostics(raw, **kwargs)
            assert diags
            for diag in diags:
                assert set(diag) == {
                    "action",
                    "path",
                    "detail",
                    "from",
                    "to",
                    "suggestion",
                }

    def test_actions_come_from_the_closed_vocabulary(self) -> None:
        for raw, kwargs in self._probes():
            for diag in repair_json_diagnostics(raw, **kwargs)[1]:
                assert diag["action"] in self._ACTIONS, diag["action"]

    def test_unused_from_to_slots_are_none(self) -> None:
        # The ambiguous-date suggest rewrites no value, so from/to stay None.
        _, diags = repair_json_diagnostics(json.dumps("03/04/2024"), schema=_DATE_SCHEMA)
        suggests = [d for d in diags if d["action"] == "suggest"]
        assert suggests
        for diag in suggests:
            assert diag["from"] is None
            assert diag["to"] is None

    def test_value_matches_loads_and_valid_json_has_no_diagnostics(self) -> None:
        raw = '{"items": "1, 2, 3"}'
        value, _ = repair_json_diagnostics(raw, schema=_ITEMS_SCHEMA)
        assert value == repair_json_loads(raw, schema=_ITEMS_SCHEMA)
        valid, valid_diags = repair_json_diagnostics('{"a": 1}')
        assert valid == {"a": 1}
        # v1 scope: schema-free repair of valid JSON emits no diagnostics.
        assert valid_diags == []


class TestArgumentContracts:
    @pytest.mark.parametrize("fn", [repair_json, repair_json_loads, repair_json_diagnostics])
    def test_non_str_input_raises_type_error(self, fn: Any) -> None:
        with pytest.raises(TypeError):
            fn(1)  # type: ignore[arg-type]

    def test_strict_and_schema_together_raise(self) -> None:
        with pytest.raises(
            ValueError, match=re.escape("schema and strict cannot be used together.")
        ):
            repair_json('{"a": 1}', strict=True, schema={"type": "object"})

    def test_salvage_without_schema_raises(self) -> None:
        with pytest.raises(ValueError, match=re.escape("salvage=True requires schema.")):
            repair_json_loads('{"a": 1}', salvage=True)

    def test_non_dict_schema_raises(self) -> None:
        # Plain non-dict, non-model schemas are rejected (pydantic v2 models
        # are accepted: see the e2e suite).
        with pytest.raises(
            ValueError,
            match=re.escape(
                "schema must be a JSON Schema dict, boolean schema, or pydantic v2 model."
            ),
        ):
            repair_json_loads('{"a": 1}', schema=42)  # type: ignore[arg-type]


_NUM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"n": {"type": "number"}},
    "required": ["n"],
}


class TestLocale:
    """The `locale=` knob: known conventions beat the en-US assumption."""

    def test_tag_and_dict_forms_override_the_en_us_assumption(self) -> None:
        raw = '{"n": "1,234"}'
        assert repair_json_loads(raw, schema=_NUM_SCHEMA, locale="de-DE") == {"n": 1.234}
        assert repair_json_loads(raw, schema=_NUM_SCHEMA, locale="de_de") == {"n": 1.234}
        assert repair_json_loads(
            raw, schema=_NUM_SCHEMA, locale={"decimal": ",", "grouping": "."}
        ) == {"n": 1.234}
        # The default assumption for the same input:
        assert repair_json_loads(raw, schema=_NUM_SCHEMA) == {"n": 1234}
        assert repair_json_loads(raw, schema=_NUM_SCHEMA, locale="en-US") == {"n": 1234}

    def test_known_locale_has_no_disclosure_diagnostic(self) -> None:
        _, diags = repair_json_diagnostics('{"n": "1,234"}', schema=_NUM_SCHEMA, locale="de-DE")
        assert all(d["action"] != "suggest" for d in diags)

    @pytest.mark.parametrize(
        "bad",
        [
            "en-IN",  # Lakh grouping is not supported
            "en-PK",
            "1x",
            5,
            ["de"],
            {"decimal": ","},  # missing grouping
            {"grouping": "."},  # missing decimal
            {"decimal": "ab", "grouping": "."},  # multi-char value
            {"decimal": 5, "grouping": "."},  # non-str value
        ],
    )
    def test_bad_locale_raises_value_error(self, bad: object) -> None:
        with pytest.raises(ValueError, match="locale"):
            repair_json_loads('{"n": "1,234"}', schema=_NUM_SCHEMA, locale=bad)  # type: ignore[arg-type]


class TestTier4Ambiguity:
    """Auto-mode separator ambiguity: assume en-US, schema-checked, disclosed."""

    def test_number_field_assumes_en_us_with_disclosure(self) -> None:
        value, diags = repair_json_diagnostics('{"n": "1,234"}', schema=_NUM_SCHEMA)
        assert value == {"n": 1234}
        suggests = [d for d in diags if d["action"] == "suggest"]
        assert len(suggests) == 1
        # The suggestion names the discarded reading's override: suggesting
        # the winner's own locale would be a no-op.
        assert suggests[0]["suggestion"] == "locale='de-DE'"

    def test_schema_decides_the_ambiguous_reading_without_disclosure(self) -> None:
        capped: dict[str, Any] = {
            "type": "object",
            "properties": {"n": {"type": "number", "maximum": 1000}},
            "required": ["n"],
        }
        value, diags = repair_json_diagnostics('{"n": "1,234"}', schema=capped)
        assert value == {"n": 1.234}
        assert all(d["action"] != "suggest" for d in diags)

    def test_integer_field_is_type_disambiguated_silently(self) -> None:
        # "1,234" has exactly one integral reading (1234); 1.234 is not an
        # integer: the declared type alone resolves it.
        value, diags = repair_json_diagnostics('{"count": "1,234"}', schema=_COUNT_SCHEMA)
        assert value == {"count": 1234}
        assert all(d["action"] != "suggest" for d in diags)

    def test_unresolvable_ambiguity_refusal_carries_the_locale_hint(self) -> None:
        # A single separated number whose readings all fail the declared
        # type: the knob could change the outcome, so it is named.
        with pytest.raises(ValueError, match="pass locale='en-US' or 'de-DE'"):
            repair_json_loads('{"count": "1,23"}', schema=_COUNT_SCHEMA)

    def test_prose_without_a_single_number_gets_the_plain_refusal(self) -> None:
        # Two numbers (or none): no locale could change the outcome, so
        # upstream's bare message is kept.
        for raw in ('{"count": "between 10 and 20"}', '{"count": "0x10"}'):
            with pytest.raises(ValueError) as excinfo:
                repair_json_loads(raw, schema=_COUNT_SCHEMA)
            assert str(excinfo.value) == "Expected integer at $.count."


class TestExtractionTiers:
    """tors-native single-number extraction and percent-by-type."""

    def test_percent_by_declared_type(self) -> None:
        assert repair_json_loads('{"n": "50%"}', schema=_NUM_SCHEMA) == {"n": 0.5}
        assert repair_json_loads('{"count": "50%"}', schema=_COUNT_SCHEMA) == {"count": 50}

    def test_currency_and_prose_single_number_extraction(self) -> None:
        assert repair_json_loads('{"n": "$50.0"}', schema=_NUM_SCHEMA) == {"n": 50.0}
        assert repair_json_loads('{"n": "USD 50"}', schema=_NUM_SCHEMA) == {"n": 50}
        assert repair_json_loads('{"n": "value is 42 units"}', schema=_NUM_SCHEMA) == {"n": 42}

    def test_whitespaced_number_keeps_the_declared_type(self) -> None:
        # Python's int()/float() accept surrounding whitespace: " 5" is an
        # integer on integer fields and a float on number fields.
        assert repair_json_loads('{"count": " 5"}', schema=_COUNT_SCHEMA) == {"count": 5}
        assert repair_json_loads('{"n": " 5"}', schema=_NUM_SCHEMA) == {"n": 5.0}

    def test_leading_decimal_point_is_never_dropped(self) -> None:
        # ".5" must never coerce to 5 on an integer field (the grammar
        # would extract "5" and drop the decimal marker).
        with pytest.raises(ValueError, match="Expected integer at"):
            repair_json_loads('{"count": ".5"}', schema=_COUNT_SCHEMA)
        # Number fields read it as the decimal it is.
        assert repair_json_loads('{"n": ".5"}', schema=_NUM_SCHEMA) == {"n": 0.5}


class TestExactNumbers:
    """Python's unbounded int() semantics: never a saturating cast."""

    _INT_SCHEMA: dict[str, Any] = {
        "type": "object",
        "properties": {"n": {"type": "integer"}},
        "required": ["n"],
    }

    def test_big_integer_strings_stay_exact(self) -> None:
        raw = '{"n": "12345678901234567890123"}'
        assert repair_json_loads(raw, schema=self._INT_SCHEMA) == {"n": 12345678901234567890123}

    def test_big_integral_floats_convert_to_their_exact_decimal(self) -> None:
        # int(1e30) in Python is the exact value of the binary float.
        raw = '{"n": 1e30}'
        assert repair_json_loads(raw, schema=self._INT_SCHEMA, skip_json_loads=True) == {
            "n": 1000000000000000019884624838656
        }

    def test_big_int_to_string_coercion(self) -> None:
        raw = '{"id": 12345678901234567890123}'
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"id": {"type": "string"}},
            "required": ["id"],
        }
        assert repair_json_loads(raw, schema=schema) == {"id": "12345678901234567890123"}

    def test_non_finite_to_string_uses_pythons_repr_spellings(self) -> None:
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"v": {"type": "string"}},
            "required": ["v"],
        }
        assert repair_json_loads('{"v": NaN}', schema=schema) == {"v": "nan"}
        assert repair_json_loads('{"v": Infinity}', schema=schema) == {"v": "inf"}
        assert repair_json_loads('{"v": -Infinity}', schema=schema) == {"v": "-inf"}

    def test_non_finite_numbers_reject_under_numeric_schemas(self) -> None:
        # §9.5: JSON Schema validation cannot represent non-finite numbers.
        for raw in ('{"n": NaN}', '{"n": Infinity}'):
            with pytest.raises(ValueError):
                repair_json_loads(raw, schema=_NUM_SCHEMA)

    def test_oversized_integers_honor_the_interpreter_digit_cap(self) -> None:
        # The str spelling serializes the exact digits (it never builds a
        # Python int), while the object spellings must build a real int and
        # so inherit CPython's CVE-2020-10735 guard, refusing exactly the
        # value json.loads refuses for the same text.
        digits = "1" * 5_000
        raw = '{"n": ' + digits + "}"
        assert repair_json(raw) == raw
        for call in (repair_json_loads, repair_json_diagnostics):
            with pytest.raises(ValueError, match="Exceeds the limit"):
                call(raw)
        with pytest.raises(ValueError, match="Exceeds the limit"):
            json.loads(raw)

    def test_oversized_integer_in_a_diagnostic_payload_honors_the_digit_cap(self) -> None:
        # Dropping the property removes the integer from the repaired value,
        # but diagnostics still marshal the dropped `from` value. That side
        # payload must not become a route around CPython's conversion guard.
        raw = '{"n": ' + "1" * 5_000 + "}"
        schema: dict[str, Any] = {"type": "object", "additionalProperties": False}
        assert repair_json(raw, schema=schema) == "{}"
        assert repair_json_loads(raw, schema=schema) == {}
        with pytest.raises(ValueError, match="Exceeds the limit"):
            repair_json_diagnostics(raw, schema=schema)

    def test_the_digit_cap_is_the_interpreters_runtime_setting(self) -> None:
        # Not a hard-coded threshold: lifting the interpreter's cap makes the
        # exact integer marshal, and the default cap refuses it again.
        digits = "7" * 5_000
        raw = '{"n": ' + digits + "}"
        original = sys.get_int_max_str_digits()
        try:
            sys.set_int_max_str_digits(0)
            assert repair_json_loads(raw) == {"n": int(digits)}
        finally:
            sys.set_int_max_str_digits(original)
        with pytest.raises(ValueError, match="Exceeds the limit"):
            repair_json_loads(raw)

    def test_big_integer_marshalling_ignores_a_monkey_patched_builtin_int(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Rebound `builtins.int` must not be able to substitute the value:
        # the marshaller calls the `int` TYPE, not the builtins attribute.
        digits = "9" * 30
        raw = '{"n": ' + digits + "}"
        expected = int(digits)
        monkeypatch.setattr("builtins.int", lambda *args, **kwargs: "hijacked")
        try:
            result: Any = repair_json_loads(raw)
        except Exception as exc:  # noqa: BLE001 - the failure is the assertion below
            result = exc
        finally:
            # Restore before the runner's own teardown: a rebound
            # `builtins.int` breaks pytest's warning filters, so the failure
            # must surface as this test's assertion, not as a runner error.
            monkeypatch.undo()
        assert result == {"n": expected}


class TestRobustness:
    """Adversarial-input recursion and stack-depth regressions."""

    def test_garbage_separated_comment_runs_raise_instead_of_crashing(self) -> None:
        # '/x' chains parse_json <-> parse_comment without unwinding: 2
        # stack frames per 2 chars; without the depth guard this segfaults
        # near 11k pairs.
        for pattern in ("/x", "/*", "a/"):
            with pytest.raises(
                ValueError, match="Input nesting exceeds the supported parser recursion depth"
            ):
                repair_json(pattern * 12_000, skip_json_loads=True)

    def test_comma_merged_object_fragments_raise_instead_of_crashing(self) -> None:
        # `{"a":1}` + `, "k":1}` * N is handled by complete_object_parse's
        # comma-merge continuation, which recurses into parse_object per
        # fragment; without the depth guard this overflowed the native stack
        # (an uncatchable SIGSEGV) at a few thousand fragments on a worker
        # stack. The guard caps it and raises the same catchable ValueError as
        # the other deep-recursion paths.
        with pytest.raises(
            ValueError, match="Input nesting exceeds the supported parser recursion depth"
        ):
            repair_json('{"a":1}' + ', "k":1}' * 2_000, skip_json_loads=True)
        # the schema-guided path flows `schema` through the same guarded site:
        with pytest.raises(
            ValueError, match="Input nesting exceeds the supported parser recursion depth"
        ):
            repair_json(
                '{"a":1}' + ', "k":1}' * 2_000,
                schema={"type": "object"},
                skip_json_loads=True,
            )

    def test_comma_merged_fragments_below_the_cap_still_merge(self) -> None:
        # The guard must fire only past MAX_NESTING, never on an ordinary
        # merge chain: a regression that over-counts depth would raise early
        # and silently change behavior on inputs upstream handles: the exact
        # parity-risk class this guard is scoped to avoid.
        payload = '{"a":1}' + "".join(f', "k{i}":1}}' for i in range(150))
        merged = repair_json_loads(payload, skip_json_loads=True)
        assert merged == {"a": 1, **{f"k{i}": 1 for i in range(150)}}

    def test_merged_array_continuation_chains_raise_instead_of_crashing(self) -> None:
        # `{"a":[0],` + `["b":[0],` * N nests through the array-continuation
        # merge: a '[' at the key position merges into the previous
        # array-valued member, and the merged array's first item: a string
        # followed by ':': is a missing object start parsed by parse_object
        # directly, whose key scan sees another '[' and merges again. That
        # cycle had no depth guard anywhere on it: it grew the native stack
        # per fragment and overflowed: an uncatchable SIGSEGV around 8k
        # fragments (main thread; fewer on worker-sized stacks): instead of
        # the documented catchable ValueError. The continuation guard caps
        # it like every other deep-recursion path.
        payload = '{"a":[0],' + '["b":[0],' * 2_000 + "1]"
        with pytest.raises(
            ValueError, match="Input nesting exceeds the supported parser recursion depth"
        ):
            repair_json(payload, skip_json_loads=True)
        # schema-guided and salvage parsing flow through the same guarded site:
        with pytest.raises(
            ValueError, match="Input nesting exceeds the supported parser recursion depth"
        ):
            repair_json(payload, schema={"type": "object"}, skip_json_loads=True)
        with pytest.raises(
            ValueError, match="Input nesting exceeds the supported parser recursion depth"
        ):
            repair_json(payload, schema={"type": "object"}, salvage=True, skip_json_loads=True)

    def test_merged_array_continuations_below_the_cap_still_merge(self) -> None:
        # The guard must fire only past MAX_NESTING, never on an ordinary
        # merge chain: nested chains below the cap still merge every
        # fragment (an over-counting regression would raise early), and
        # same-level sequential merges never accrue depth at all:
        # enter/leave is balanced per continuation.
        assert repair_json_loads('{"a":[0],["b":[0],["b":[0],1]', skip_json_loads=True) == {
            "a": [0, {"b": [0, {"b": [0], "1": ""}]}]
        }
        expected: dict[str, Any] = {"b": [0], "1": ""}
        for _ in range(149):
            expected = {"b": [0, expected]}
        payload = '{"a":[0],' + '["b":[0],' * 150 + "1]"
        assert repair_json_loads(payload, skip_json_loads=True) == {"a": [0, expected]}
        assert repair_json_loads('{"a":[1], [2], [3]}', skip_json_loads=True) == {"a": [1, 2, 3]}

    def test_continuation_chains_cap_at_max_nesting_exactly(self) -> None:
        # Both continuation recursions share the MAX_NESTING budget with
        # structural nesting. The comma chain spends 1 (the initial `{`) +
        # 1 per fragment (scalar values add nothing): 199 fragments parse
        # (depth 200), the 200th raises. The array-merge chain spends the
        # same 1 + 1 per fragment plus 1 for the innermost fragment's
        # `[0]` value (a container nested inside every merge): 198
        # fragments parse, the 199th raises. Pinning the exact edges
        # catches future accounting drift in either direction:
        # over-counting an edge rejects inputs the cap admits, missing one
        # reopens the crash.
        comma_ok = '{"a":1}' + ', "k":1}' * 199
        assert repair_json_loads(comma_ok, skip_json_loads=True) == {"a": 1, "k": 1}
        with pytest.raises(
            ValueError, match="Input nesting exceeds the supported parser recursion depth"
        ):
            repair_json('{"a":1}' + ', "k":1}' * 200, skip_json_loads=True)
        expected: dict[str, Any] = {"b": [0], "1": ""}
        for _ in range(197):
            expected = {"b": [0, expected]}
        merge_ok = '{"a":[0],' + '["b":[0],' * 198 + "1]"
        assert repair_json_loads(merge_ok, skip_json_loads=True) == {"a": [0, expected]}
        with pytest.raises(
            ValueError, match="Input nesting exceeds the supported parser recursion depth"
        ):
            repair_json('{"a":[0],' + '["b":[0],' * 199 + "1]", skip_json_loads=True)

    def test_set_like_array_retries_stay_capped_without_rejecting_the_boundary(self) -> None:
        # Nested empty/set-like objects spend one depth unit on `{` entry and
        # one on the empty-object retry descent, so 100 nested levels are
        # accepted (depth 200) and 101 raise the documented nesting ValueError.
        expected: Any = ["x"]
        for _ in range(99):
            expected = [expected]
        raw_ok = "{" * 100 + "'x'" + "}" * 100
        assert repair_json_loads(raw_ok, skip_json_loads=True) == expected

        raw_over = "{" * 101 + "'x'" + "}" * 101
        with pytest.raises(
            ValueError, match="Input nesting exceeds the supported parser recursion depth"
        ):
            repair_json(raw_over, skip_json_loads=True)

    def test_empty_object_array_retry_cycle_raises_instead_of_crashing(self) -> None:
        # A right curly quote string containing `"}` followed by `:` cycles
        # parse_array_items -> parse_object -> repair_empty_object_result ->
        # parse_array at the same cursor position. Guarding the retry descent
        # caps the cycle at MAX_NESTING instead of overflowing the native stack.
        with pytest.raises(
            ValueError, match="Input nesting exceeds the supported parser recursion depth"
        ):
            repair_json('[\u201d"}\u201d:', skip_json_loads=True)

    def test_nested_llm_fence_blocks_raise_instead_of_crashing(self) -> None:
        # Repeated `"```json` openers inside a container chain
        # parse_json -> parse_string -> parse_json_llm_block -> parse_json.
        # Run in a child process so any regression fails cleanly with a non-zero
        # exit instead of terminating the pytest worker with SIGSEGV.
        script = (
            "import tors\n"
            "payload = '[' + '\"```json' * 8000\n"
            "expected = 'Input nesting exceeds the supported parser recursion depth.'\n"
            "for name in ('repair_json', 'repair_json_loads', 'repair_json_diagnostics'):\n"
            "    fn = getattr(tors, name)\n"
            "    for skip in (False, True):\n"
            "        try:\n"
            "            fn(payload, skip_json_loads=skip)\n"
            "        except ValueError as exc:\n"
            "            assert expected in str(exc), f'{name} skip={skip}: {exc!r}'\n"
            "        else:\n"
            "            raise AssertionError(f'{name} skip={skip} did not raise ValueError')\n"
        )
        done = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        assert done.returncode == 0, f"returncode={done.returncode}\n{done.stdout}\n{done.stderr}"

    def test_buffer_edits_at_rewound_positions_still_repair_exactly(self) -> None:
        # The parser's edits are issued from the cursor, and a schema that
        # drops a branch rewinds it: this input splits a duplicate key around
        # position 23 and then retries its object from position 0, so the
        # buffer's edit positions are not monotone. The repair must stay exact
        # on both lanes (a monotonicity assumption baked into the buffer would
        # corrupt the text here), and the whole call must stay total.
        raw = r'{"k":1, "y": [{"a":1 "a":2}]}'
        assert repair_json_loads(raw, skip_json_loads=True) == {
            "k": 1,
            "y": [{"a": 1}, {"a": 2}],
        }
        drop_y: dict[str, Any] = {
            "type": "object",
            "properties": {"k": {"type": "integer"}},
            "additionalProperties": False,
        }
        assert repair_json_loads(raw, schema=drop_y, skip_json_loads=True) == {"k": 1}
        assert repair_json(raw, schema=drop_y, skip_json_loads=True) == '{"k": 1}'

    def test_related_recursion_shapes_route_through_guarded_edges(self) -> None:
        # Siblings of the continuation chains that do pass guarded edges on
        # every cycle: string-colon objects nested inside arrays (`["b": [`
        # per level, each through parse_json's '[' branch) and salvage-mode
        # comma-merging (every salvage fragment re-enters parse_json).
        # Pinning them keeps a future refactor from quietly rerouting these
        # shapes past the guards.
        with pytest.raises(
            ValueError, match="Input nesting exceeds the supported parser recursion depth"
        ):
            repair_json("[" + '"b": [' * 2_000, skip_json_loads=True)
        with pytest.raises(
            ValueError, match="Input nesting exceeds the supported parser recursion depth"
        ):
            repair_json(
                '{"a":1}' + ', "k":1}' * 2_000,
                schema={"type": "object"},
                salvage=True,
                skip_json_loads=True,
            )

    def test_strict_mode_has_no_continuation_merges(self) -> None:
        # Both continuation merges are repairs and never fire in strict
        # mode: the comma shape surfaces strict's own multiple-elements
        # error, and the array-merge shape parses without merging.
        with pytest.raises(ValueError, match="Multiple top-level JSON elements"):
            repair_json('{"a":1}, "k":1}', strict=True, skip_json_loads=True)
        assert repair_json_loads('{"a":[0],["b":[0],1]', strict=True, skip_json_loads=True) == {
            "a": [0],
            "b": [0],
        }

    @pytest.mark.timing
    def test_escaped_delimiter_run_in_a_string_body_is_not_quadratic(self) -> None:
        # `{` + `{\"k\": 1}` * n + `}` puts 2n escaped quotes through
        # scan_string_body's escape normalizer; every pop-then-push repair
        # used to rebuild the brace/class counters by rescanning the whole
        # accumulator (O(n^2): ~1.2s at 16k fragments, minutes at the MiB
        # scale: 2.05e9 chars scanned for a 160 KB document, measured).
        # The one-level undo record makes each repair O(1). Absolute wall
        # bound with a large margin over the linear cost (~8ms at 32k) and
        # far under the quadratic (~5s at 32k); the shape is pinned too, so
        # a fast-but-wrong path cannot pass on the wall bound alone.

        n = 32_000
        payload = "{" + r"{\"k\": 1}" * n + "}"
        result = assert_bounded(
            lambda: repair_json_loads(payload, skip_json_loads=True),
            1.5,
            samples=3,
            label=f"the escaped-delimiter run at {n} fragments",
        )
        assert result == {}

    def test_recursion_class_grammar_sweep_stays_total(self) -> None:
        # A seeded sweep over a grammar of every stack-growing construct the
        # parser has: both continuation merges (the array-merge chain
        # needs its array-valued head member `{"a":[0],` to arm the merge
        # hook; the bare fragment chain parses iteratively), structural
        # nesting, string-colon objects, comment runs, escaped keys, parens
        #: at fragment counts far past every cap and past the measured
        # unguarded-crash thresholds (the array-merge chain SIGSEGVs around
        # 8k fragments on the main thread, the comma chain around 15k).
        # Every input must either parse or raise ValueError: a parse build
        # with an unguarded cycle anywhere in this grammar kills the
        # process (which is exactly the loud signal this pin exists to
        # send). Over-aggressive guarding is not this pin's job: the
        # below-cap and boundary tests assert the parses it would break.
        rng = random.Random(20260908)
        chains: list[tuple[str, Callable[[int], str]]] = [
            ("array_merge", lambda n: '{"a":[0],' + '["b":[0],' * n + "1]"),
            ("comma_merge", lambda n: '{"a":1}' + ', "k":1}' * n),
            ("strcolon_nest", lambda n: "[" + '"b": [' * n),
            ("llm_fence_nest", lambda n: "[" + '"```json' * n),
            ("brace_nest", lambda n: '{"a":' * n),
            ("bracket_nest", lambda n: "[" * n),
            ("paren_nest", lambda n: "(" * n),
        ]
        junks = ["", " ", "\n", "/*x*/", "/x", "junk ", ' "s",', "1,", "}"]
        for case in range(48):
            name, build = chains[case % len(chains)]
            count = rng.randrange(250, 20_000)
            # Two thirds pure chains (the crash shapes), one third with
            # junk spliced between fragments: the chains break, but the
            # junk-with-fragments interaction stays covered at scale.
            if case % 3 == 2:
                fragment = {"array_merge": '["b":[0],', "comma_merge": ', "k":1}'}.get(
                    name, build(1)
                )
                payload = (fragment + rng.choice(junks)) * (count // 8)
            else:
                payload = build(count)
            try:
                repair_json(payload, skip_json_loads=True)
            except ValueError:
                pass  # the capped, documented outcome for runaway chains

    @pytest.mark.timing
    def test_backslash_run_before_array_close_is_not_quadratic(self) -> None:
        # `'["' + ']'*n + '\\\\' + '" x'` (an even backslash run makes the
        # close backslash-adjacent) still drove O(n^2) after the memoized
        # `]` lookahead: cached_skip_to_character's `s[m-1] != '\\'` write
        # guard suppressed the memo for exactly those matches, so every `]`
        # rescanned the remaining input (~12s at n=200k before the guard was
        # lifted; the interleaved `']' + '\\\\'` spelling is the same class).
        # Load-robust spelling: min-of-3 pass-on-first-clean
        # (tests/loop_harness.py), so one scheduler hit no longer fails the
        # cell while a quadratic relapse inflates every sample and fails.
        n = 200_000
        result = assert_bounded(
            lambda: repair_json_loads('["' + "]" * n + '\\\\" x', skip_json_loads=True),
            3.0,
            samples=3,
            label="the backslash-run repair at n=200k",
        )
        # pin the shape (byte-identical to json-repair 0.63.4 at every n):
        # the even run halves to nothing, the close survives as content.
        assert result == [("]" * n) + '" x']

    @pytest.mark.timing
    def test_objval_close_run_with_delimiter_gap_is_not_quadratic(self) -> None:
        # `'{"a": "' + '}'*n + '"' + 'y'*n + '"z'`: every `}` in the run ran
        # the `}`-branch's UNmemoized `skip_to_character(&[lstring_delimiter])`
        # over the same long quote-free gap (~5.5s at n=100k before the scan
        # was memoized; the memoized `}` lookahead one line above it already
        # made the rest of the branch linear).
        n = 100_000
        result = assert_bounded(
            lambda: repair_json_loads(
                '{"a": "' + "}" * n + '"' + "y" * n + '"z', skip_json_loads=True
            ),
            3.0,
            samples=3,
            label="the objval close-run repair at n=100k",
        )
        assert result == {"a": ("}" * n) + '"' + ("y" * n) + '"z'}

    @pytest.mark.timing
    def test_regex_character_class_quote_run_is_not_quadratic(self) -> None:
        # `'{"a": "[' + 'x"'*n + '"}'`: with a regex character class open and
        # no `]` anywhere ahead, every closing-quote candidate ran
        # quote_belongs_to_regex_character_class's UNmemoized
        # `skip_to_character(&[']'])` to the end of input (~12s at n=100k
        # before the scan was memoized through the string state).
        n = 100_000
        result = assert_bounded(
            lambda: repair_json_loads('{"a": "[' + 'x"' * n + '"}', skip_json_loads=True),
            3.0,
            samples=3,
            label="the regex-class quote-run repair at n=100k",
        )
        # The parity of the quote run decides the closer (the last quote
        # closes on odd runs, stays content on even ones): even n keeps
        # every pair as content: `{"a": "[" + 'x"'*n}`.
        assert result == {"a": "[" + ('x"' * n)}

    @pytest.mark.timing
    def test_object_key_colon_run_is_not_quadratic(self) -> None:
        # `'{' + 'a:b,'*n + '}'`: unquoted object keys put the scan in
        # ObjectKey context, where every `:` ran two UNmemoized
        # skip_to_character lookaheads over the whole remaining member run
        # (~25s at n=100k before both scans were memoized). The repaired
        # value is n-independent (the duplicate key splits collapse), so the
        # shape pin is a constant.
        n = 100_000
        result = assert_bounded(
            lambda: repair_json_loads("{" + "a:b," * n + "}", skip_json_loads=True),
            3.0,
            samples=3,
            label="the object-key colon-run repair at n=100k",
        )
        assert result == {"a": "b"}

    @pytest.mark.timing
    def test_internal_quote_run_in_array_string_is_not_quadratic(self) -> None:
        # `'["' + 'a"'*n + '"]'`: every internal quote candidate in an
        # array-context string body walked handle_right_delimiter_candidate's
        # delimiter-pairing loop over all remaining quotes (~7s at n=100k
        # before the walk outcomes were cached). The pin holds for every n:
        # the quote pairing keeps every internal quote as content and the
        # final quote closes the string.
        n = 100_000
        result = assert_bounded(
            lambda: repair_json_loads('["' + 'a"' * n + '"]', skip_json_loads=True),
            3.0,
            samples=3,
            label="the internal quote-run repair at n=100k",
        )
        assert result == ['a"' * n]

    @pytest.mark.timing
    def test_interleaved_close_and_escape_run_is_not_quadratic(self) -> None:
        # `'["' + (']' + '\\\\')*k + '" x'`: the interleaved even-backslash
        # runs made the escape normalizer rewrite the accumulator tail once
        # per pair, and each rewrite rebuilt the whole accumulator
        # (rebuild_unmatched_opening_braces): O(k) per pair, O(k^2) total
        # (~12s at k=100k). The rewrite now pops the counter-neutral
        # backslash and appends through the incremental bookkeeping, O(1)
        # per pair. (Upstream rebuilds per rewrite and stays quadratic.)
        k = 100_000
        result = assert_bounded(
            lambda: repair_json_loads('["' + ("]" + "\\\\") * k + '" x', skip_json_loads=True),
            3.0,
            samples=3,
            label="the interleaved close-and-escape repair at k=100k",
        )
        # Each pair but the last contributes `]\` (the `]` is kept, the
        # even run halves to one backslash); the last pair's run collapses
        # entirely before the closing quote, and the tail rides along.
        assert result == [("]" + "\\") * (k - 1) + "]" + '" x']

    def test_well_formed_surrogate_pairs_survive(self) -> None:
        # A legal \udXXX\udCXX pair is the astral char it encodes, and
        # ensure_ascii re-emits the identical pair bytes.
        assert repair_json('["\\ud83d\\ude00",]') == '["\\ud83d\\ude00"]'
        assert repair_json('["\\ud83d\\ude00",]', ensure_ascii=False) == '["😀"]'
        assert repair_json_loads('["\\ud83d\\ude00",]') == ["😀"]

    @pytest.mark.parametrize(
        "call",
        [repair_json, repair_json_loads, repair_json_diagnostics],
        ids=["repair_json", "repair_json_loads", "repair_json_diagnostics"],
    )
    def test_lone_surrogates_in_input_raise_unicode_encode_error(self, call: Callable) -> None:
        # A raw lone surrogate cannot cross the FFI boundary as `&str`, so
        # every spelling raises rather than silently substituting (the
        # `JsonRepairer.push` half of this contract lives in
        # tests/test_json_repair_streaming.py).
        with pytest.raises(UnicodeEncodeError):
            call('"\ud800"')


class TestTotality:
    """`repair_json_loads` is total over surrogate-free input.

    The three spellings are one repair: the object tree must equal
    `json.loads(repair_json(s))` (with the nothing-recoverable empty-string
    sentinel as the bare `""` on both sides), and the only repair exception
    any of them may surface is the documented `ValueError`/`TimeoutError`,
    never a parser-internal escape (`json.JSONDecodeError`, `RecursionError`,
    a panic). Raw lone surrogates keep their separate boundary refusal.
    """

    # Inputs from every documented divergence class and every structural
    # corner the repair lanes can take. Every one must obey the contract.
    _TOTALITY_CORPUS = [
        "",
        "   ",
        "{}",
        "[]",
        '{"a": 1}',
        # Repairs that move text: duplicate keys, escaped keys, dropped braces.
        '[{"a":1 "a":2}]',
        '{\\"a\\": 1}',
        '"a": 1}',
        '{"a": 1',
        # Comments, fences, prose around a payload, multiple top-level values.
        '# c\n{"a": 1}',
        '/* c */ [1, 2]',
        '// c\n{"a": 1}',
        'prose ```json {"a": 1} ``` tail',
        '{"a": 1}{"b": 2}',
        'junk {"a": 1} junk',
        # Numbers at every edge: exact big ints, non-finite, lossy floats.
        '{"n": 9223372036854775808}',
        '{"n": "' + "9" * 40 + '"}',
        '{"n": NaN}',
        '{"n": -Infinity}',
        '{"n": 1e400}',
        '{"n": 1.1.1}',
        # Strings: escapes, surrogate pairs, unicode, the sentinel.
        '"\\ud83d\\ude00"',
        '""',
        '"unterminated',
        '{"k": "tab\\there"}',
        # Nesting at and past the documented cap.
        "[" * 200 + "]" * 200,
        "[" * 400 + "]" * 400,
    ]

    @staticmethod
    def _same_value(actual: Any, expected: Any) -> None:
        # NaN is the documented carve-out from value equality (NaN != NaN),
        # so both sides are compared through their canonical serialization,
        # which is NaN-blind and type-exact for every value the repair lanes
        # produce.
        assert json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)

    @classmethod
    def _assert_spellings_agree(cls, raw: str) -> None:
        """The totality contract for one input: value, or the same refusal."""
        try:
            text = repair_json(raw)
        except ValueError as exc:
            # JSONDecodeError is a ValueError subclass, but it is precisely
            # the parser-internal escape this contract forbids.
            assert not isinstance(exc, json.JSONDecodeError)
            # A repair that refuses (the nesting cap, a strict-mode
            # violation) refuses identically on the object spellings.
            with pytest.raises(ValueError) as loads_exc:
                repair_json_loads(raw)
            assert str(loads_exc.value) == str(exc)
            with pytest.raises(ValueError):
                repair_json_diagnostics(raw)
            return
        try:
            expected = "" if text == "" else json.loads(text)
        except ValueError as exc:
            # Invalid repaired text must fail this test, not masquerade as
            # the oversized-integer refusal merely because JSONDecodeError
            # is also a ValueError.
            assert not isinstance(exc, json.JSONDecodeError), (raw, text, exc)
            # json.loads refused the repaired text (an integer past the
            # interpreter's digit cap): the object spellings refuse it too.
            with pytest.raises(ValueError):
                repair_json_loads(raw)
            with pytest.raises(ValueError):
                repair_json_diagnostics(raw)
            return
        cls._same_value(repair_json_loads(raw), expected)
        value, diagnostics = repair_json_diagnostics(raw)
        cls._same_value(value, expected)
        assert isinstance(diagnostics, list)

    @pytest.mark.parametrize("raw", _TOTALITY_CORPUS)
    def test_the_spellings_agree_with_json_loads_of_repair_json(self, raw: str) -> None:
        self._assert_spellings_agree(raw)

    @pytest.mark.parametrize(
        "raw",
        ["[" * 400 + "]" * 400, "{" * 400, "[" + "{" * 200],
        ids=["arrays", "objects", "mixed"],
    )
    def test_a_refusal_is_a_value_error_not_a_parser_escape(self, raw: str) -> None:
        # A repair that refuses says why in the documented ValueError. It
        # never surfaces a parser-internal escape: `json.JSONDecodeError`
        # (a ValueError subclass, so told apart by type) or `RecursionError`
        # (not a ValueError at all: the depth cap exists so a deep input is
        # an ordinary catchable error rather than a crashed interpreter).
        for call in (repair_json, repair_json_loads, repair_json_diagnostics):
            try:
                call(raw)
            except ValueError as exc:
                assert not isinstance(exc, json.JSONDecodeError), (raw, exc)
                assert "nesting exceeds" in str(exc), (raw, exc)
            except RecursionError:  # pragma: no cover - the failure
                pytest.fail(f"RecursionError escaped for {raw[:16]!r}...")
            else:
                pytest.fail(f"{call.__name__} returned instead of refusing over-cap nesting")

    @given(text=st.text(max_size=48))
    @settings(max_examples=200, deadline=None)
    def test_arbitrary_text_obeys_the_same_equivalence(self, text: str) -> None:
        # Arbitrary unicode, not just JSON-shaped mutations: the repair
        # lanes' garbage-skip means any text is a valid input.
        self._assert_spellings_agree(text)


class TestFenceSameLinePayload:
    """Same-line fence content is an info string; the payload is still found."""

    @pytest.mark.parametrize(
        ("raw", "want"),
        [
            ("```[1,2]", [1, 2]),
            ("```json[1,2]", [1, 2]),
            ("``` [1,2]", [1, 2]),
            ("```[1,2]\n```", [1, 2]),
        ],
    )
    def test_same_line_container_payload_is_recovered(self, raw: str, want: list[Any]) -> None:
        assert repair_json_loads(raw) == want


class TestFoldRevert:
    """The mechanical fold never turns valid input into a failure."""

    def test_incompatible_value_keeps_its_original_key(self) -> None:
        # "Data" folds to "data", but 5 is not an object: renaming would
        # turn a valid document into a coercion failure, so the key stays.
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"data": {"type": "object"}},
        }
        assert repair_json_loads('{"Data": 5}', schema=schema) == {"Data": 5}

    def test_compatible_value_still_folds(self) -> None:
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"first_name": {"type": "string"}},
        }
        assert repair_json_loads('{"First Name": "Ada"}', schema=schema) == {"first_name": "Ada"}


class TestDedup:
    """CPython set/dict.fromkeys collapses duplicate shapes."""

    def test_set_object_collapses_duplicate_members(self) -> None:
        assert repair_json_loads("{'a', 'b', 'a'}", schema={"type": "object"}, salvage=True) == {
            "a": None,
            "b": None,
        }

    def test_duplicate_required_entries_collapse_in_errors(self) -> None:
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"a": {"type": "integer"}},
            "required": ["a", "a"],
        }
        with pytest.raises(ValueError) as excinfo:
            repair_json_loads("{}", schema=schema)
        assert str(excinfo.value) == "Missing required properties at $: a"


class TestAllOfPrePass:
    """allOf guidance reaches the fast path like the repair lane."""

    _SCHEMA: dict[str, Any] = {
        "allOf": [{"properties": {"d": {"type": "string", "format": "date"}}}]
    }
    _KEY_SCHEMA: dict[str, Any] = {"allOf": [{"properties": {"first_name": {"type": "string"}}}]}

    def test_allof_wrapped_formats_normalize_on_both_paths(self) -> None:
        raw = '{"d": "2024/03/15"}'
        assert repair_json_loads(raw, schema=self._SCHEMA) == {"d": "2024-03-15"}
        assert repair_json_loads(raw, schema=self._SCHEMA, skip_json_loads=True) == {
            "d": "2024-03-15"
        }

    def test_allof_wrapped_keys_rename_on_both_paths(self) -> None:
        raw = '{"First Name": "Ada"}'
        assert repair_json_loads(raw, schema=self._KEY_SCHEMA) == {"first_name": "Ada"}
        assert repair_json_loads(raw, schema=self._KEY_SCHEMA, skip_json_loads=True) == {
            "first_name": "Ada"
        }


class TestUnionDiagnosticsRollback:
    """Speculative union branches leave no diagnostics behind."""

    def test_failed_branch_actions_are_not_reported(self) -> None:
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {
                "v": {
                    "oneOf": [
                        {
                            "type": "object",
                            "properties": {
                                "x": {"type": "integer"},
                                "z": {"type": "string"},
                            },
                            "required": ["z"],
                        },
                        {"type": "object"},
                    ]
                }
            },
            "required": ["v"],
        }
        raw = '{"v": {"x": "5", "y": 2}}'
        value, diags = repair_json_diagnostics(raw, schema=schema, skip_json_loads=True)
        # Branch 1 would coerce "5" -> 5 but fails on the required "z";
        # branch 2 wins unchanged, and the losing branch's records are
        # rolled back with the discarded candidate.
        assert value == {"v": {"x": "5", "y": 2}}
        assert diags == []

    def test_winning_branch_actions_are_not_reported(self) -> None:
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"v": {"anyOf": [{"type": "integer"}, {"type": "boolean"}]}},
            "required": ["v"],
        }
        value, diags = repair_json_diagnostics('{"v": "5"}', schema=schema)
        # Branch 1 wins by coercing "5" -> 5; branch records are
        # speculative either way and never reach the returned log.
        assert value == {"v": 5}
        assert diags == []


class TestDateShapesExtended:
    """The extended date-shape accept list."""

    @pytest.mark.parametrize(
        ("fmt", "raw", "want"),
        [
            ("date-time", "2024/03/15 14:30", "2024-03-15T14:30:00"),
            ("date-time", "2024/03/15 14:30:05", "2024-03-15T14:30:05"),
            ("date", "15 March, 2024", "2024-03-15"),
            ("date", "15 Mar, 2024", "2024-03-15"),
            ("date", "2024/3/5", "2024-03-05"),  # strtime shapes are padding-tolerant
        ],
    )
    def test_extended_shapes_normalize(self, fmt: str, raw: str, want: str) -> None:
        schema: dict[str, Any] = {"type": "string", "format": fmt}
        assert repair_json_loads(json.dumps(raw), schema=schema) == want

    def test_iso_dashes_require_two_digit_padding(self) -> None:
        # jiff's iso parser is strict on padding: "2024-3-5" stays
        # untouched for validation to judge.
        assert repair_json_loads(json.dumps("2024-3-5"), schema=_DATE_SCHEMA) == "2024-3-5"


class TestDiagnosticsVocabularyCompleteness:
    """Every §6.4 action fires somewhere: the vocabulary is real."""

    def test_wrap_array_is_recorded(self) -> None:
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"items": {"type": "array", "items": {"type": "string"}}},
            "required": ["items"],
        }
        _, diags = repair_json_diagnostics('{"items": "not json"}', schema=schema)
        assert any(d["action"] == "wrap_array" for d in diags)

    def test_insert_default_is_recorded_on_the_malformed_path(self) -> None:
        # The parse-side default insertion (object.rs finalize) records too,
        # not just the fast path's schema-layer insertion.
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"x": {"type": "integer", "default": 1}},
        }
        value, diags = repair_json_diagnostics("{", schema=schema, skip_json_loads=True)
        assert value == {"x": 1}
        assert any(d["action"] == "insert_default" for d in diags)

    def test_drop_property_is_recorded_on_the_parser_path(self) -> None:
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"a": {"type": "integer"}},
            "required": ["a"],
            "additionalProperties": False,
        }
        raw = "{a: 1, extra: 2}"
        value, diags = repair_json_diagnostics(raw, schema=schema, skip_json_loads=True)
        assert value == {"a": 1}
        assert any(d["action"] == "drop_property" and d["path"] == "$.extra" for d in diags)

    def test_drop_item_is_recorded(self) -> None:
        schema: dict[str, Any] = {
            "type": "array",
            "items": [{"type": "integer"}, {"type": "integer"}],
            "additionalItems": False,
        }
        raw = "[1, 2, 3]"
        value, diags = repair_json_diagnostics(raw, schema=schema, skip_json_loads=True)
        assert value == [1, 2]
        assert any(d["action"] == "drop_item" for d in diags)

    def test_skip_fragment_is_recorded_in_salvage(self) -> None:
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"a": {"type": "integer"}},
            "required": ["a"],
        }
        raw = "garbage {b: 2} more {a: 1}"
        value, diags = repair_json_diagnostics(
            raw, schema=schema, salvage=True, skip_json_loads=True
        )
        assert value == {"a": 1}
        assert any(d["action"] == "skip_fragment" for d in diags)

    def test_fill_and_unwrap_string_actions(self) -> None:
        # fill: a missing value (a member whose value position holds a
        # separator) takes the schema's const.
        fill_schema: dict[str, Any] = {
            "type": "object",
            "properties": {"kind": {"const": "sum"}},
            "required": ["kind"],
        }
        value, diags = repair_json_diagnostics('{"kind":}', schema=fill_schema)
        assert value == {"kind": "sum"}
        assert [d["action"] for d in diags] == ["fill"]
        # unwrap_string: a JSON-encoded string unwrapped to an array.
        unwrap_schema: dict[str, Any] = {
            "type": "object",
            "properties": {"items": {"type": "array", "items": {"type": "string"}}},
            "required": ["items"],
        }
        assert any(
            d["action"] == "unwrap_string"
            for d in repair_json_diagnostics(
                '{"items": "[\\"a\\", \\"b\\"]"}', schema=unwrap_schema
            )[1]
        )


class TestNothingRecoverableUnderSchema:
    """Under ``schema=``, the ""-nothing-recoverable value is itself validated
    against the schema instead of escaping as the sentinel return the
    schema-free spelling documents: a non-string-typed schema turns "nothing
    recoverable" into the same ``ValueError`` every other nonconformant value
    raises, while a string-typed schema accepts it (an empty string is a valid
    string). Consumers build degrade paths on the raise, so it is pinned."""

    def test_nothing_recoverable_raises_under_a_typed_schema(self) -> None:
        with pytest.raises(ValueError):
            repair_json_loads("no JSON anywhere in this prose", schema=_COUNT_SCHEMA)

    def test_empty_input_raises_under_a_typed_schema(self) -> None:
        with pytest.raises(ValueError):
            repair_json_loads("", schema=_COUNT_SCHEMA)

    def test_object_schema_names_the_expected_type_in_the_error(self) -> None:
        with pytest.raises(ValueError, match="object"):
            repair_json_loads("plain prose, no braces at all", schema=_KEY_SCHEMA)

    def test_string_schema_accepts_the_sentinel(self) -> None:
        # A string-typed schema legitimately accepts "": the raise is the
        # typed-schema behavior, not an unconditional one.
        assert repair_json_loads("no JSON anywhere", schema={"type": "string"}) == ""


class TestRepairDeadline:
    """deadline_ms bounds pathological repair shapes: a bounded abort, not a
    speed-up, and a strict no-op when unset."""

    # Empty-object classification remains quadratic; duplicate-key splitting
    # is linear but still exercises the buffer-edit deadline path. Sized so
    # unbounded execution (~750ms at n=800k) clears the 50ms budget by a wide
    # multiple even on fast hosts while keeping the bounded abort quick.
    _DUP_KEY = "[{" + '"a":1 "a":1 ' * 800_000 + "}]"
    _EMPTY_OBJ = "[" + "{ }" * 200_000 + "]"

    @pytest.mark.timing
    @pytest.mark.parametrize(
        "raw",
        [_DUP_KEY, _EMPTY_OBJ],
        ids=["dup-key", "empty-object"],
    )
    def test_a_pathological_input_is_bounded_by_the_deadline(self, raw: str) -> None:
        # A real bound: the abort lands well under 2s instead of completing
        # the parse. Load-robust spelling: min-of-3 pass-on-first-clean
        # (tests/loop_harness.py), so one scheduler hit on a single sample does
        # not fail the cell.

        def fire() -> None:
            with pytest.raises(TimeoutError, match="deadline"):
                repair_json(raw, deadline_ms=50)

        assert_bounded(fire, 2.0, samples=3, label="the deadline-bounded abort")

    @pytest.mark.parametrize(
        "raw",
        [
            "[{" + '"a":1 "a":1 ' * 50 + "}]",
            "[" + "{ }" * 50 + "]",
            '["' + "]" * 50 + '\\\\" x',
        ],
        ids=["dup-key", "empty-object", "string-scan"],
    )
    def test_a_generous_deadline_does_not_change_output(self, raw: str) -> None:
        # Below the deadline the result is byte-identical to the unbounded call.
        assert repair_json(raw, deadline_ms=_GENEROUS_DEADLINE_MS) == repair_json(raw)

    @pytest.mark.timing
    def test_the_backslash_string_scan_stays_linear(self) -> None:
        # `'["' + ']'*n + '\\\\' + '" x'` was the third bounded quadratic
        # (tens of seconds at n=200k) until the lookahead memo's write
        # guard was lifted: backslash-adjacent matches memoize exactly for
        # anchored starts. Pin the wall so it stays that way (~4ms at
        # n=200k; TestRobustness carries the same shape with its
        # oracle-pinned output).
        raw = '["' + "]" * 200_000 + '\\\\" x'
        assert_bounded(
            lambda: repair_json(raw), 2.0, samples=3, label="the backslash string scan at n=200k"
        )

    @pytest.mark.timing
    def test_the_escaped_object_shape_stays_linear(self) -> None:
        # '[' + '{\\"k\\":1 ' * n + ']' was the fourth quadratic (30s+ at
        # n=200k) until continuation work made the empty-object reparse
        # bounded per fragment. Pin the wall so it stays that way
        # (~20ms at n=200k; the old quadratic would need tens of seconds).
        raw = "[" + '{\\"k\\":1 ' * 200_000 + "]"
        assert_bounded(
            lambda: repair_json(raw),
            2.0,
            samples=3,
            label="the escaped-object shape at n=200k",
        )

    @pytest.mark.timing
    def test_a_large_valid_input_does_not_trip_a_generous_deadline(self) -> None:
        # The deadline distinguishes pathological shape from benign size: a
        # multi-MB well-formed document parses far under a generous budget
        # (an input-size cap could not tell the two apart).
        big = "[" + ",".join(f'{{"k{i}": {i}}}' for i in range(100_000)) + "]"
        assert len(big) > 1_000_000
        repair_json(big, deadline_ms=5_000)  # must not raise

    @pytest.mark.parametrize("bad", [0.0, -5.0, float("nan"), float("inf")])
    def test_non_positive_or_non_finite_deadline_raises_value_error(self, bad: float) -> None:
        with pytest.raises(ValueError):
            repair_json("{}", deadline_ms=bad)

    def test_all_three_spellings_honor_the_deadline(self) -> None:
        raw = "[{" + '"a":1 "a":1 ' * 5_000 + "}]"
        with pytest.raises(TimeoutError):
            repair_json(raw, deadline_ms=_EXPIRED_DEADLINE_MS)
        with pytest.raises(TimeoutError):
            repair_json_loads(raw, deadline_ms=_EXPIRED_DEADLINE_MS)
        with pytest.raises(TimeoutError):
            repair_json_diagnostics(raw, deadline_ms=_EXPIRED_DEADLINE_MS)

    @pytest.mark.parametrize(
        "name,call",
        [
            ("repair_json", repair_json),
            ("repair_json_loads", repair_json_loads),
            ("repair_json_diagnostics", repair_json_diagnostics),
        ],
    )
    def test_the_timeout_message_names_the_called_spelling(self, name: str, call) -> None:
        # The same wording as diff_opcodes' TimeoutError, fronted with the
        # called spelling's own name (an immediately-expired budget aborts on
        # the first clock check). The contract is the message's SEMANTICS —
        # the called name, both numbers in ms, and elapsed >= deadline.
        raw = "[{" + '"a":1 "a":1 ' * 5_000 + "}]"
        with pytest.raises(
            TimeoutError,
            match=rf"^{name} deadline exceeded: elapsed [\d.]+ms > deadline_ms [\d.]+ms",
        ) as excinfo:
            call(raw, deadline_ms=_EXPIRED_DEADLINE_MS)
        numbers = re.search(
            r"elapsed ([\d.]+)ms > deadline_ms ([\d.]+)ms", str(excinfo.value)
        )
        assert numbers is not None, str(excinfo.value)
        elapsed_ms, deadline_ms = (float(group) for group in numbers.groups())
        assert deadline_ms == round(_EXPIRED_DEADLINE_MS, 3)
        assert elapsed_ms >= deadline_ms

    @pytest.mark.timing
    def test_the_budget_includes_the_strict_fast_path(self) -> None:
        # The clock starts at the top of repair(), so the strict fast path
        # (json.loads attempt) burns the budget too: a multi-MB document
        # whose fast path fails at the truncated tail must report the whole
        # attempt as elapsed, not start a fresh clock at the repair parser.
        # Comparing reported elapsed time to call wall time keeps this check
        # host-speed-independent: on clean code the clock covers nearly the
        # whole call, whereas a parser-local clock started after the fast path
        # misses the upfront scan.
        raw = "[" + ",".join(f'{{"k{i}": {i}}}' for i in range(400_000))[:-1]
        pattern = r"elapsed ([\d.]+)ms > deadline_ms ([\d.]+)ms"

        def measure() -> tuple[float, float]:
            start = time.perf_counter()
            with pytest.raises(TimeoutError, match=pattern) as excinfo:
                repair_json(raw, deadline_ms=1)
            wall_ms = (time.perf_counter() - start) * 1000.0
            reported = float(re.search(r"elapsed ([\d.]+)ms", str(excinfo.value)).group(1))
            return reported, wall_ms

        def check(sample: tuple[float, float]) -> None:
            reported, wall_ms = sample
            assert reported >= 0.5 * wall_ms, (
                f"reported {reported:.1f}ms of {wall_ms:.1f}ms wall: the strict "
                "fast path is outside the deadline budget"
            )

        first_clean(measure, check, label="the strict-fast-path deadline budget")

    @pytest.mark.parametrize("skip_json_loads", [False, True], ids=["fast-path", "repair-parser"])
    def test_a_valid_document_past_a_tiny_budget_raises_timeout(
        self, skip_json_loads: bool
    ) -> None:
        # The budget is a bound on all the call's work, the strict fast path
        # included: a valid document that takes longer than the budget raises
        # TimeoutError whether the work goes to the fast-path scanner or to
        # the repair parser, rather than returning an answer the caller's
        # budget says was already too late. Both lanes meter their own scans,
        # so the abort lands during the scan instead of after it.
        raw = "[" + ",".join(f'{{"k{i}": {i}}}' for i in range(100_000)) + "]"
        with pytest.raises(TimeoutError, match=r"^repair_json deadline exceeded:"):
            repair_json(raw, skip_json_loads=skip_json_loads, deadline_ms=1)

    @pytest.mark.parametrize("skip_json_loads", [False, True], ids=["fast-path", "repair-parser"])
    @pytest.mark.parametrize("raw", ["[1, 2, 3]", '{"a": 1}'], ids=["array", "object"])
    def test_an_already_expired_budget_raises_consistently_on_small_valid_json(
        self, skip_json_loads: bool, raw: str
    ) -> None:
        # Both strict_fast_path and Parser::set_deadline force the first
        # sampled clock read, so an already-expired budget raises TimeoutError
        # consistently on both lanes even on a tiny valid container.
        with pytest.raises(TimeoutError, match=r"^repair_json deadline exceeded:"):
            repair_json(raw, skip_json_loads=skip_json_loads, deadline_ms=_EXPIRED_DEADLINE_MS)

    @pytest.mark.parametrize(
        ("raw", "label"),
        [
            # One O(n) number run inside a single dispatch turn.
            ('{"k": ' + "1" * 2_000_000 + "}", "number run"),
            # One O(n) comment run per comment shape.
            ('{"k": 1 #' + "y" * 2_000_000 + "\n}", "hash comment"),
            ('{"k": 1 //' + "y" * 2_000_000 + "\n}", "line comment"),
            ('{"k": 1 /*' + "y" * 2_000_000 + "*/}", "block comment"),
            # One O(n) whitespace run between tokens.
            ('{"k":' + " " * 2_000_000 + "1}", "whitespace run"),
        ],
        ids=["number", "hash-comment", "line-comment", "block-comment", "whitespace"],
    )
    def test_single_long_runs_honor_the_deadline(self, raw: str, label: str) -> None:
        # Every FFI spelling of a scan the parser meets as one dispatch turn
        # must honour the budget. The mid-scan attribution (the run's own
        # chunked checks noticing an expiry the dispatch loop had not yet
        # seen) is pinned deterministically at the Rust level, in
        # `src/json_repair/parser.rs`; this pins the Python contract: a
        # generous budget returns byte-identically, and an expired one raises
        # through the run's own chunked deadline check.
        assert repair_json(raw, skip_json_loads=True) == repair_json(
            raw, skip_json_loads=True, deadline_ms=_GENEROUS_DEADLINE_MS
        ), label
        with pytest.raises(TimeoutError, match=r"^repair_json deadline exceeded:"):
            repair_json(raw, skip_json_loads=True, deadline_ms=_EXPIRED_DEADLINE_MS)

    def test_a_live_deadline_does_not_recolor_strict_errors(self) -> None:
        # The deadline discriminates by payload, not by timing: a
        # strict-mode violation under a generous live budget is still the
        # documented ValueError, never a TimeoutError.
        with pytest.raises(ValueError, match="strict mode"):
            repair_json('{"a" 1}', strict=True, deadline_ms=_GENEROUS_DEADLINE_MS)
        with pytest.raises(ValueError, match="Missing opening object brace in strict mode"):
            repair_json(
                '"a": 1}', strict=True, skip_json_loads=True, deadline_ms=_GENEROUS_DEADLINE_MS
            )

    def test_missing_opening_brace_recovery_honors_deadline_in_strict_mode(self) -> None:
        # Mid-scan expiry inside validate_strict_object_body is pinned
        # deterministically in src/json_repair/strict.rs; this test pins the
        # Python FFI contract that strict missing-opening-brace recovery
        # surfaces TimeoutError rather than masking expiry as ValueError.
        raw = '"a": "' + "x" * 200_000 + '"}'
        with pytest.raises(TimeoutError, match=r"^repair_json deadline exceeded:"):
            repair_json(raw, strict=True, skip_json_loads=True, deadline_ms=_EXPIRED_DEADLINE_MS)

    @pytest.mark.parametrize(
        ("name", "call"),
        [
            ("repair_json", repair_json),
            ("repair_json_loads", repair_json_loads),
        ],
    )
    @pytest.mark.parametrize("skip_json_loads", [False, True], ids=["default", "skip-loads"])
    def test_missing_opening_brace_recovery_honors_deadline_in_non_strict_mode(
        self, name: str, call: Callable[..., Any], skip_json_loads: bool
    ) -> None:
        # Unlike the upfront valid-JSON fast path, missing-opening-brace
        # recovery runs inside the repair parser and must honor deadline_ms.
        small = '"a": [0, 1, 2]}'
        assert call(
            small, skip_json_loads=skip_json_loads, deadline_ms=_GENEROUS_DEADLINE_MS
        ) == call(small, skip_json_loads=skip_json_loads)
        big = '"a": [' + "0," * 100_000 + "0]}"
        with pytest.raises(TimeoutError, match=rf"^{name} deadline exceeded:"):
            call(big, skip_json_loads=skip_json_loads, deadline_ms=_EXPIRED_DEADLINE_MS)

    def test_schema_and_salvage_paths_honor_the_deadline(self) -> None:
        # The schema-guided and salvage fragment loops route through the
        # same dispatch-loop check; an expired budget aborts on both.
        raw = "[{" + '"a":1 "a":1 ' * 5_000 + "}]"
        with pytest.raises(TimeoutError):
            repair_json_loads(raw, schema={"type": "array"}, deadline_ms=_EXPIRED_DEADLINE_MS)
        with pytest.raises(TimeoutError):
            repair_json_loads(
                raw, schema={"type": "array"}, salvage=True, deadline_ms=_EXPIRED_DEADLINE_MS
            )

    def test_double_serialized_valid_container_honors_the_deadline(self) -> None:
        # Schema string-container unwrapping (salvage=False) uses the metered
        # strict parser rather than an unmetered loads_strict pass: a generous
        # budget unwraps identically to unbounded, and an expired budget raises
        # TimeoutError. (The mid-unwrap attribution without fast-path help is
        # also pinned deterministically in src/json_schema_impl.rs.)
        arr_schema: dict[str, Any] = {
            "type": "object",
            "properties": {"payload": {"type": "array"}},
            "required": ["payload"],
        }
        arr_inner = "[" + ",".join("0" for _ in range(50_000)) + "]"
        arr_raw = json.dumps({"payload": arr_inner})
        assert repair_json_loads(
            arr_raw, schema=arr_schema, deadline_ms=_GENEROUS_DEADLINE_MS
        ) == {"payload": [0] * 50_000}
        with pytest.raises(TimeoutError, match=r"^repair_json_loads deadline exceeded:"):
            repair_json_loads(arr_raw, schema=arr_schema, deadline_ms=_EXPIRED_DEADLINE_MS)

        obj_schema: dict[str, Any] = {
            "type": "object",
            "properties": {"payload": {"type": "object"}},
            "required": ["payload"],
        }
        obj_inner = "{" + ",".join(f'"k{i}":{i}' for i in range(20_000)) + "}"
        obj_raw = json.dumps({"payload": obj_inner})
        with pytest.raises(TimeoutError, match=r"^repair_json_loads deadline exceeded:"):
            repair_json_loads(obj_raw, schema=obj_schema, deadline_ms=_EXPIRED_DEADLINE_MS)

    @pytest.mark.timing
    def test_salvage_unwrap_nested_repair_inherits_the_deadline(self) -> None:
        # The salvage unwrap of a double-serialized container inherits the
        # caller's deadline clock, so a nested repair of a quadratic payload
        # aborts at the budget instead of running the inner pass to completion.
        # The outer strict parse of this 75 KB string takes < 1ms, the
        # unmetered nested empty-object repair takes ~10s+ (far past the 1.5s
        # ceiling), and the metered abort lands near the 100ms budget.
        nested = "[" + "{ }" * 25_000 + "]"
        raw = '{"payload": "' + nested + '"}'
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"payload": {"type": "object"}},
            "required": ["payload"],
        }

        def fire() -> None:
            with pytest.raises(TimeoutError):
                repair_json_loads(raw, schema=schema, salvage=True, deadline_ms=100)

        assert_bounded(fire, 1.5, samples=3, label="the nested salvage unwrap")

    @pytest.mark.timing
    @pytest.mark.parametrize(
        "name,call",
        [
            ("repair_json", repair_json),
            ("repair_json_loads", repair_json_loads),
            ("repair_json_diagnostics", repair_json_diagnostics),
        ],
    )
    def test_the_salvage_unwrap_escape_is_bounded_in_all_spellings(
        self, name: str, call
    ) -> None:
        # Same nested-clock inheritance check across all three public spellings
        # using the quadratic empty-object payload (~10s+ unmetered vs ~100ms
        # bounded), so dropping the inherited clock fails the 1.5s ceiling.
        nested = "[" + "{ }" * 25_000 + "]"
        raw = '{"payload": "' + nested + '"}'
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"payload": {"type": "object"}},
            "required": ["payload"],
        }

        def fire() -> None:
            with pytest.raises(TimeoutError):
                call(raw, schema=schema, salvage=True, deadline_ms=100)

        assert_bounded(
            fire, 1.5, samples=3, label=f"the salvage unwrap escape via {name}"
        )

    @pytest.mark.timing
    def test_allof_wrapping_anyof_stays_bounded(self) -> None:
        # Composition: anyOf (whose loop head is the forced check) nested
        # inside allOf (whose members ride the per-call entry sample) inside
        # an object property: the abort must fire through both wrappers.
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {
                "value": {
                    "allOf": [
                        {"anyOf": [{"type": "string", "enum": ["nope"]} for _ in range(20_000)]},
                    ]
                }
            },
            "required": ["value"],
        }

        def fire() -> None:
            with pytest.raises(TimeoutError):
                repair_json_loads('{"value": 123}', schema=schema, deadline_ms=1)

        assert_bounded(
            fire, 2.0, samples=3, label="the allOf-wrapping-anyOf composition"
        )

    @pytest.mark.timing
    def test_ref_fanout_over_a_huge_array_stays_bounded(self) -> None:
        # $ref-driven work over a large instance — every item's schema
        # is a one-hop $ref, so the chain walk repeats per item; the
        # per-item repair_value_d entry sample must keep the walk bounded.
        schema: dict[str, Any] = {
            "$defs": {"item": {"type": "integer"}},
            "type": "array",
            "items": {"$ref": "#/$defs/item"},
        }
        raw = "[" + ",".join(f'"{i}"' for i in range(300_000)) + "]"

        def fire() -> None:
            with pytest.raises(TimeoutError):
                repair_json_loads(raw, schema=schema, deadline_ms=1)

        assert_bounded(fire, 2.0, samples=3, label="the $ref fanout over 300k items")

    # The schema layer's own alignment work (key ladder, union retries,
    # coercion, fill-missing, validation) samples the same clock so a schema
    # whose fast path succeeds cannot swallow an expiry whole (the
    # post-fast-path check only runs when the fast path falls through).
    _LADDER_SCHEMA: dict[str, Any] = {
        "type": "object",
        "additionalProperties": False,
        "properties": {f"property_{i:06}": {"type": "integer"} for i in range(1000)},
    }
    _LADDER_KEYS = 20_000

    @pytest.mark.timing
    def test_the_schema_key_ladder_is_bounded_by_the_deadline(self) -> None:
        # A 1000-property schema with near-miss keys drives the fuzzy
        # ladder (an O(properties) jaro sweep + sort per unknown key)
        # through repair_value; unbounded, 20k keys run ~5.5s. Under a 1ms
        # budget the call must abort well under a second.
        raw = "{" + ",".join(f'"propertx_{i:06}": {i}' for i in range(self._LADDER_KEYS)) + "}"

        def fire() -> None:
            with pytest.raises(TimeoutError):
                repair_json_loads(raw, schema=self._LADDER_SCHEMA, deadline_ms=1)

        assert_bounded(fire, 1.0, samples=3, label="the 20k-key fuzzy ladder")

    @pytest.mark.timing
    def test_one_unknown_key_over_a_wide_schema_is_bounded_by_the_deadline(self) -> None:
        # The per-property axis: a single unknown key sweeps O(properties)
        # jaro comparisons, and the per-key entry check cannot bound a sweep
        # from inside — a 100k-property sweep past a 5ms budget answered
        # with the clock read only once, at the sweep's end. The ladder
        # now samples the clock per property (the enum scorer's design:
        # the forced read, because short window-disjoint comparisons
        # never consult a clock internally, plus the remainder handed to
        # each long one), so the abort lands within the sweep.
        #
        # The observable floor for ANY budget is the schema's own
        # pre-repair phase (resolve + the root validator's compile, both
        # eager in the repairer constructor and linear in properties —
        # ~0.5s at 100k): the deadline's granularity there is the phase,
        # not the property (see docs/api.md's deadline section). So the
        # pin asserts the ABORT (never a masked return). The sibling
        # ladder cell above retains the wall-clock separation; this
        # shape's bounded and unbounded walls overlap too closely.
        schema = {
            "type": "object",
            "additionalProperties": False,
            "properties": {f"prop_{i:06d}": {"type": "string"} for i in range(100_000)},
        }

        # No wall band here: on a shared runner the schema's pre-repair floor
        # and the unbounded sweep overlap (measured bounded 752-1019 ms
        # against unbounded 998-1294 ms at 100k properties), so no ceiling
        # separates "aborted inside the sweep" from "aborted after it". The
        # per-key sweep's own interruption is pinned with real separation
        # (bounded ~1 s against a ~5.5 s unbounded band) by the ladder cell
        # above; what this cell still proves is the wide axis's contract: the
        # abort fires, and never masks.
        with pytest.raises(TimeoutError):
            repair_json_loads(
                '{"totally_unknown_key_xyz": "v"}', schema=schema, deadline_ms=5
            )
        # The masking shape: a budget the base phases outrun must STILL
        # abort (the ladder's first consult reads a long-expired clock),
        # never return a repair that ignored the budget.
        with pytest.raises(TimeoutError):
            repair_json_loads(
                '{"totally_unknown_key_xyz": "v"}', schema=schema, deadline_ms=1
            )

    def test_the_schema_union_branch_loop_is_bounded_by_the_deadline(self) -> None:
        # A union whose winning branch sits at the end of a long anyOf:
        # the losing branches burn the budget branch by branch, and the
        # late win returns through the fast path (no fall-through check
        # left to catch the expiry). The loop head must sample the clock.
        schema: dict[str, Any] = {
            "anyOf": [{"type": "string", "enum": ["nope"]} for _ in range(20_000)]
            + [{"type": "string"}],
        }
        with pytest.raises(TimeoutError):
            repair_json_loads("123", schema=schema, deadline_ms=_EXPIRED_DEADLINE_MS)

    def test_a_generous_deadline_does_not_change_schema_path_output(self) -> None:
        # Below the deadline the schema-path result is identical to the
        # unbounded call (the schema-path mirror of the parser-path pin).
        schema: dict[str, Any] = {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "first_name": {"type": "string"},
                **{f"property_{i:06}": {"type": "integer"} for i in range(50)},
            },
        }
        raw = '{"First_Name": "Ada", "propertx_000000": 1}'
        assert repair_json_loads(
            raw, schema=schema, deadline_ms=_GENEROUS_DEADLINE_MS
        ) == repair_json_loads(raw, schema=schema)

    # ---- Schema-layer sample-point pins: every clock check is load-bearing.
    # Each test below was mutation-verified: temporarily deleting the check
    # it guards (the entry sample in repair_value_d, the forced union /
    # type-union / ladder loop-head checks, the normalize_keys /
    # prenormalize_dates / suggest_scan walk samples) makes exactly one of
    # these fail, so a future refactor cannot silently disarm the clock.

    @pytest.mark.timing
    def test_the_allof_member_fold_is_bounded_by_the_deadline(self) -> None:
        # A long allOf member list whose fold work per member is trivial
        # (boolean-true members) and whose branch bodies fire no other
        # check: the per-member entry sample in repair_value_d is the only
        # reader. Delete it and the fold sweeps all members and the fast
        # path returns (no TimeoutError, ~140ms), so pytest.raises is the
        # discriminator.
        schema: dict[str, Any] = {
            "allOf": [{"properties": {"y": {"type": "integer"}}}] + [True] * 100_000,
        }

        def fire() -> None:
            with pytest.raises(TimeoutError):
                repair_json_loads('{"y": "7"}', schema=schema, deadline_ms=1)

        assert_bounded(fire, 2.0, samples=3, label="the allOf member fold")

    @pytest.mark.timing
    def test_the_allof_fold_is_bounded_on_the_parser_path_too(self) -> None:
        # The fold pin above rides the fast path, where the advisory walkers'
        # own samples cover the same walk; with skip_json_loads=True the
        # walkers never run and repair_value_d's per-member ENTRY sample is
        # the only clock reader in the fold (mutation-verified: deleting it
        # lets the 100k-member fold complete and the call return, masking
        # the expiry — the tiny document gives the parser's separate counter
        # no read, and validate's entry check is one increment past 100k
        # unchecked calls, still short of a 256th).
        schema: dict[str, Any] = {
            "allOf": [{"properties": {"y": {"type": "integer"}}}] + [True] * 100_000,
        }

        def fire() -> None:
            with pytest.raises(TimeoutError):
                repair_json_loads(
                    '{"y": "7"}', schema=schema, skip_json_loads=True, deadline_ms=1
                )

        assert_bounded(fire, 2.0, samples=3, label="the allOf fold on the parser path")

    @pytest.mark.timing
    def test_the_allof_fold_over_a_huge_value_is_bounded_on_the_parser_path(self) -> None:
        # The discriminator the 100k-member pin above cannot be: there the
        # mutant is caught by the validator-compilation cost tripping the
        # post-fast-path check (compile ~ fold for trivial members). Here
        # the members compile free (booleans) and the EXPENSE lives in the
        # fold itself: every Chain::True member re-runs
        # normalize_missing_values over the whole value (O(members x
        # value)), so with the walkers skipped the per-member ENTRY sample
        # in repair_value_d is the only reader that can bound it. Mutation-
        # verified: deleting the entry check walks all members (~seconds)
        # and the call RETURNS (validate's single entry tick never reaches
        # a 256th read), so pytest.raises is the discriminator.
        big = "[" + ",".join(str(i % 10) for i in range(300_000)) + "]"
        schema: dict[str, Any] = {"allOf": [True] * 4_000}

        def fire() -> None:
            with pytest.raises(TimeoutError):
                repair_json_loads(big, schema=schema, skip_json_loads=True, deadline_ms=50)

        # Unbounded the fold walks 4000 x ~2MB (~1-4s); the sampled entry
        # check latches within the first few hundred members (~a few
        # hundred MB walked). 1.5s clears both margins.
        assert_bounded(fire, 1.5, samples=3, label="the allOf fold over the huge value")

    @pytest.mark.timing
    def test_union_branch_clones_cannot_stampede_past_the_budget(self) -> None:
        # The forced union loop-head check bounds the loop past expiry to
        # a small slice of the clone+repair+validate work: measured on a
        # quiet box the 1ms budget burns inside the strict fast path and
        # the reported elapsed is a fraction of the plain parse (the
        # schema-less repair of the same 5MB value under a generous
        # deadline, ~7ms), where the unbounded failure mode (no forced
        # check at all) runs all 120 branch clones over the 5MB value,
        # ~2.8s, ~400x that parse unit. The gate is machine-scaled against
        # the parse unit measured on THIS runner (min-of-3; the bounded
        # call runs twice and the smaller reported elapsed wins, so a load
        # spike between the measurements cannot flip the ratio): 4x the
        # unit, measured behavior at ~0.4x and the unbounded mode ~400x.
        raw = '"' + "a" * 5_000_000 + '"'
        schema: dict[str, Any] = {"anyOf": [{"type": "integer"}] * 120}
        import time as _time

        def parse_unit_ms() -> float:
            start = _time.perf_counter()
            repair_json(raw, deadline_ms=60_000)
            return (_time.perf_counter() - start) * 1000.0

        def bounded_elapsed_ms() -> float:
            with pytest.raises(TimeoutError, match=r"elapsed ([\d.]+)ms") as excinfo:
                repair_json_loads(raw, schema=schema, deadline_ms=1)
            return float(re.search(r"elapsed ([\d.]+)ms", str(excinfo.value)).group(1))

        unit = min(parse_unit_ms() for _ in range(3))
        elapsed = min(bounded_elapsed_ms() for _ in range(2))
        assert elapsed < 4 * unit, (
            f"the union loop ran {elapsed:.0f}ms against a parse unit of "
            f"{unit:.0f}ms: the forced loop-head check is not bounding the clones"
        )

    @pytest.mark.timing
    def test_the_union_head_check_keeps_expired_branches_free(self) -> None:
        # Mutation pin for the union loop head's CHECK half (the force half
        # is pinned by the stampede test above): the head check must fire
        # BEFORE a branch's clone, not inside it. Removing only the check
        # (keeping the force) still aborts — one check deeper, at the
        # branch body's entry — but then EVERY remaining branch pays a full
        # value.clone() before its sticky check: 5000 branches x 2MB is
        # ~0.5-1s of pure clones past a 1ms budget. With the check, the
        # abort lands at the first head check (~the parse time).
        raw = '"' + "a" * 2_000_000 + '"'
        schema: dict[str, Any] = {"anyOf": [{"type": "integer"}] * 5_000}

        def fire() -> float:
            with pytest.raises(TimeoutError, match=r"elapsed ([\d.]+)ms") as excinfo:
                repair_json_loads(raw, schema=schema, deadline_ms=1)
            return float(re.search(r"elapsed ([\d.]+)ms", str(excinfo.value)).group(1))

        def check(elapsed: float) -> None:
            assert elapsed < 300.0, f"the abort ran {elapsed:.0f}ms past expiry"

        first_clean(fire, check, samples=3, label="the union head check's abort")

    @pytest.mark.timing
    def test_the_type_union_head_check_keeps_expired_branches_free(self) -> None:
        # The repair_type_union mirror of the pin above: removing only the
        # loop head's CHECK (keeping the force) still aborts one check
        # deeper, at the branch body's own forced coerce entry — but then
        # EVERY remaining kind pays a full value.clone() before that check:
        # 40000 kinds x 2MB is ~1s of pure clones past a 1ms budget. With
        # the check, the abort lands at the first head check (~the parse).
        raw = '"' + "a" * 2_000_000 + '"'
        schema: dict[str, Any] = {"type": ["integer"] * 40_000}

        def fire() -> float:
            with pytest.raises(TimeoutError, match=r"elapsed ([\d.]+)ms") as excinfo:
                repair_json_loads(raw, schema=schema, deadline_ms=1)
            return float(re.search(r"elapsed ([\d.]+)ms", str(excinfo.value)).group(1))

        def check(elapsed: float) -> None:
            assert elapsed < 300.0, f"the abort ran {elapsed:.0f}ms past expiry"

        first_clean(
            fire, check, samples=3, label="the type-union head check's abort"
        )

    @pytest.mark.timing
    def test_the_type_union_branch_loop_is_bounded_by_the_deadline(self) -> None:
        # repair_type_union's loop head (force + check) with branch bodies
        # that fire no other check (coerce fails before validate, and the
        # kind count stays under the 256-sample period): deleting the head
        # check lets all 150 kinds clone the heavy value (~4s elapsed);
        # with it the abort lands at the first kind past expiry (~3ms).
        raw = '"' + "a" * 5_000_000 + '"'
        schema: dict[str, Any] = {"type": ["integer"] * 150}

        def fire() -> float:
            with pytest.raises(TimeoutError, match=r"elapsed ([\d.]+)ms") as excinfo:
                repair_json_loads(raw, schema=schema, deadline_ms=1)
            return float(re.search(r"elapsed ([\d.]+)ms", str(excinfo.value)).group(1))

        def check(elapsed: float) -> None:
            assert elapsed < 100.0, f"the abort ran {elapsed:.0f}ms past expiry"

        first_clean(
            fire, check, samples=3, label="the type-union branch loop's abort"
        )

    @pytest.mark.timing
    def test_the_ladder_sweep_cannot_stampede_past_the_budget(self) -> None:
        # key_ladder's forced check bounds the loop past expiry to a
        # sampled slice of the sweep, not the whole of it: measured on a
        # quiet box the abort lands ~30 sweeps past the 1ms budget (each
        # sweep ~15ms, one O(properties) jaro pass over 1000 names of
        # 2000 chars), where the unbounded failure mode (no forced check
        # at all) runs all 500 keys, ~500 sweeps. The gate is
        # machine-scaled, never an absolute wall: one unknown key under a
        # generous deadline measures the sweep's unit cost on THIS runner,
        # the bounded abort must land under 100x that unit (measured ~30x,
        # a 3x margin; the unbounded mode is 500x, 5x past the gate), and
        # min-of-N on both sides keeps a load spike between the
        # measurements from flipping the ratio.
        props = {f"property_{i:06}" + "x" * 2000: {"type": "integer"} for i in range(1000)}
        schema: dict[str, Any] = {
            "type": "object",
            "additionalProperties": False,
            "properties": props,
        }
        one_key = '{"propertx_000000": 0}'
        raw = "{" + ",".join(f'"propertx_{i:06}": {i}' for i in range(500)) + "}"
        import time as _time

        def unit() -> float:
            start = _time.perf_counter()
            repair_json_loads(one_key, schema=schema, deadline_ms=60_000)
            return _time.perf_counter() - start

        def bounded() -> float:
            start = _time.perf_counter()
            with pytest.raises(TimeoutError):
                repair_json_loads(raw, schema=schema, deadline_ms=1)
            return _time.perf_counter() - start

        unit_cost = min(unit() for _ in range(3))
        elapsed = min(bounded() for _ in range(2))
        assert elapsed < 100 * unit_cost, (
            f"the ladder sweep ran {elapsed:.3f}s against a one-sweep unit of "
            f"{unit_cost:.3f}s ({elapsed / unit_cost:.0f}x): the forced "
            "loop-head check is not bounding the sweep"
        )
        assert elapsed < 60.0  # hang backstop, not a performance gate

    @pytest.mark.timing
    def test_the_key_walk_cannot_sweep_a_huge_object_past_the_budget(self) -> None:
        # The rename pass's per-key sample (the walker's top-of-function
        # check fires once per CALL, so it cannot bound a single object's
        # intra-call key loop): one flat object with 200k unknown keys
        # against a 1000-property schema is O(keys x properties) fold
        # scans; without the per-key sample the pass sweeps them all
        # (~0.6-2s) before any later check consults the clock, and the
        # wall blows the budget. With it the walk stops within ~256 keys
        # of the expiry and the call aborts via the sticky error. The gate
        # is machine-scaled against a 2000-key run of the same walk under
        # a generous deadline (the per-scan unit cost on THIS runner): the
        # bounded abort costs less than that run, the unbounded sweep is
        # ~100x it, and the gate sits at 10x with min-of-N on both sides.
        schema: dict[str, Any] = {
            "type": "object",
            "additionalProperties": False,
            "properties": {f"property_{i:06}": {"type": "integer"} for i in range(1000)},
        }
        small = "{" + ",".join(f'"propertx_{i:06}": {i}' for i in range(2_000)) + "}"
        raw = "{" + ",".join(f'"propertx_{i:06}": {i}' for i in range(200_000)) + "}"
        import time as _time

        def unit() -> float:
            start = _time.perf_counter()
            repair_json_loads(small, schema=schema, deadline_ms=60_000)
            return _time.perf_counter() - start

        def bounded() -> float:
            start = _time.perf_counter()
            with pytest.raises(TimeoutError):
                repair_json_loads(raw, schema=schema, deadline_ms=1)
            return _time.perf_counter() - start

        unit_cost = min(unit() for _ in range(3))
        elapsed = min(bounded() for _ in range(2))
        assert elapsed < 10 * unit_cost, (
            f"the key walk ran {elapsed:.3f}s against a 2000-key unit of "
            f"{unit_cost:.3f}s: the per-key sample is not bounding the sweep"
        )
        assert elapsed < 60.0  # hang backstop, not a performance gate

    @pytest.mark.timing
    @pytest.mark.parametrize(
        "items_schema",
        [{"type": "string"}, {"type": "string", "format": "date-time"}],
        ids=["plain-strings", "date-strings"],
    )
    def test_the_schema_array_walks_sample_the_clock(self, items_schema: dict[str, Any]) -> None:
        # The advisory walkers (normalize_keys, prenormalize_dates,
        # suggest_scan) recursed through arrays of scalars with no clock
        # read at all: a million-item array walked to completion (~0.2-0.3s)
        # under a 1ms budget and the call returned. The per-call sample at
        # the top of each walker latches the sticky error mid-walk, and the
        # next phase-boundary check (is_valid's entry) turns it into the
        # TimeoutError.
        schema: dict[str, Any] = {"type": "array", "items": items_schema}
        raw = (
            "["
            + ",".join(
                '"2024-01-01T00:00:00Z"' if items_schema.get("format") else f'"s{i}"'
                for i in range(500_000)
            )
            + "]"
        )

        def fire() -> None:
            with pytest.raises(TimeoutError):
                repair_json_loads(raw, schema=schema, deadline_ms=1)

        assert_bounded(
            fire, 2.0, samples=3, label="the schema array walks' abort"
        )

    @pytest.mark.timing
    def test_the_date_prenormalize_walk_stops_within_the_budget(self) -> None:
        # Tightness pin for prenormalize_dates' own top-of-call sample
        # (mutation-verified: the array-walks pin above passes even with
        # the check deleted, because normalize_keys' identical sample
        # covers the same call graph — but then the bound is one FULL date
        # walk, not one sample period). The walk is made expensive per
        # item without growing the input: 100 allOf members per item, each
        # re-run through the date normalizer (~70us/item), so the unchecked
        # walk of 100k items is ~7s while the sampled walk latches within
        # its first ~1ms.
        schema: dict[str, Any] = {
            "type": "array",
            "items": {"allOf": [{"type": "string", "format": "date-time"}] * 100},
        }
        raw = "[" + ",".join('"2024-01-01T00:00:00Z"' for _ in range(100_000)) + "]"

        def fire() -> None:
            with pytest.raises(TimeoutError):
                repair_json_loads(raw, schema=schema, deadline_ms=1)

        assert_bounded(fire, 0.5, samples=3, label="the date prenormalize walk's abort")

    def test_completed_schema_work_past_the_budget_is_returned(self) -> None:
        # Soft-sampling behavior on the schema fast path: work that finishes
        # before any sampled clock check observes expiry returns its answer.
        # Compiling the 10k-property schema burns the 1ms budget before the
        # repairer clock is armed, and parsing "{}" plus validating it hits no
        # sampled clock read (staying under the 256-call period), so the valid
        # value is returned.
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {f"p{i:06}": {"type": "integer"} for i in range(10_000)},
        }
        assert repair_json_loads("{}", schema=schema, deadline_ms=1) == {}

    def test_validate_on_a_huge_valid_document_is_bounded(self) -> None:
        # A huge valid document under an expired budget: the key walks sample
        # the clock, latch the sticky error, and the call aborts instead of
        # paying the full validation. Under a generous budget, the same call
        # completes identically to the unbounded call.
        big = "[" + ",".join(f'{{"k{i}": {i}}}' for i in range(200_000)) + "]"
        schema: dict[str, Any] = {"type": "array", "items": {"type": "object"}}
        with pytest.raises(TimeoutError):
            repair_json_loads(big, schema=schema, deadline_ms=_EXPIRED_DEADLINE_MS)
        assert repair_json_loads(
            big, schema=schema, deadline_ms=_GENEROUS_DEADLINE_MS
        ) == repair_json_loads(big, schema=schema)

    @pytest.mark.timing
    def test_the_wide_union_validation_gate_is_bounded(self) -> None:
        # The fast path's is_valid uses the boolean API rather than
        # error-constructing validate (which clones the instance into every
        # failing branch error — ~7s for 5000 branches x 2MB), and validate()
        # is a force point so the clock is read before the opaque crate call.
        raw = '"' + "a" * 2_000_000 + '"'
        schema: dict[str, Any] = {"anyOf": [{"type": "integer"}] * 5_000}

        def fire(budget: int) -> None:
            with pytest.raises(TimeoutError):
                repair_json_loads(raw, schema=schema, deadline_ms=budget)

        for budget in (1, 100):
            assert_bounded(
                lambda budget=budget: fire(budget),
                1.0,
                samples=3,
                label=f"the wide union validation gate at budget={budget}",
            )
        # A wide union the value DOES satisfy still validates (the boolean
        # path changed no outcome).
        assert repair_json_loads("123", schema={"anyOf": [{"type": "integer"}] * 5_000}) == 123
        # And the error message is preserved for ordinary failing shapes.
        with pytest.raises(ValueError, match="anyOf"):
            repair_json_loads('"abc"', schema={"anyOf": [{"type": "integer"}] * 3})

    def test_suggest_scan_honors_the_budget(self) -> None:
        # The diagnostics spelling on a valid document with a heavy ladder:
        # bounded, the call aborts (the walks' sticky error surfaces; the
        # suggest-only scan itself soft-stops but can no longer mask the
        # expiry), and unbounded it reports a hint for every unknown key
        # with the output unchanged.
        schema: dict[str, Any] = {
            "type": "object",
            "additionalProperties": True,
            "properties": {f"property_{i:06}": {"type": "integer"} for i in range(300)},
        }
        raw = "{" + ",".join(f'"propertx_{i:06}": {i}' for i in range(5_000)) + "}"
        with pytest.raises(TimeoutError):
            repair_json_diagnostics(raw, schema=schema, deadline_ms=_EXPIRED_DEADLINE_MS)
        value, hints = repair_json_diagnostics(raw, schema=schema)
        assert len(hints) == 5_000
        assert value == json.loads(raw)

    @pytest.mark.parametrize(
        "name,call",
        [
            ("repair_json", repair_json),
            ("repair_json_loads", repair_json_loads),
            ("repair_json_diagnostics", repair_json_diagnostics),
        ],
    )
    def test_the_schema_path_timeout_message_names_the_called_spelling(
        self, name: str, call
    ) -> None:
        # The schema layer's abort rides the same DEADLINE_TAG payload and
        # TimeoutError translation as the parser's, fronted with the called
        # spelling's name.
        schema: dict[str, Any] = {
            "type": "object",
            "additionalProperties": False,
            "properties": {f"property_{i:06}": {"type": "integer"} for i in range(1000)},
        }
        raw = "{" + ",".join(f'"propertx_{i:06}": {i}' for i in range(20_000)) + "}"
        with pytest.raises(
            TimeoutError,
            match=rf"^{name} deadline exceeded: elapsed \d+\.\d\d\dms > deadline_ms 0\.000ms$",
        ):
            call(raw, schema=schema, deadline_ms=_EXPIRED_DEADLINE_MS)

    def test_deadline_state_does_not_leak_across_calls(self) -> None:
        # The SchemaRepairer (and its deadline triple) is per-call: a call
        # that timed out must not poison the next one, in either order.
        schema: dict[str, Any] = {
            "type": "object",
            "additionalProperties": False,
            "properties": {f"property_{i:06}": {"type": "integer"} for i in range(1000)},
        }
        raw = "{" + ",".join(f'"propertx_{i:06}": {i}' for i in range(20_000)) + "}"
        with pytest.raises(TimeoutError):
            repair_json_loads(raw, schema=schema, deadline_ms=_EXPIRED_DEADLINE_MS)
        assert repair_json_loads('{"property_000001": 5}', schema=schema) == {
            "property_000001": 5
        }
        # And a completing call before a timing-out one leaves the clock
        # armed and the abort intact.
        assert repair_json_loads('{"property_000001": 5}', schema=schema) == {
            "property_000001": 5
        }
        with pytest.raises(TimeoutError):
            repair_json_loads(raw, schema=schema, deadline_ms=_EXPIRED_DEADLINE_MS)

    def test_a_generous_deadline_does_not_change_date_and_union_shapes(self) -> None:
        # Parity on the schema-heavy shapes: date pre-normalization,
        # union retry, and the allOf fold produce byte-identical output
        # under a generous deadline.
        date_schema: dict[str, Any] = {
            "type": "array",
            "items": {"type": "string", "format": "date-time"},
        }
        date_raw = "[" + ",".join('"2024-01-01T00:00:00Z"' for _ in range(50_000)) + "]"
        assert repair_json_loads(
            date_raw, schema=date_schema, deadline_ms=_GENEROUS_DEADLINE_MS
        ) == repair_json_loads(date_raw, schema=date_schema)

        union_schema: dict[str, Any] = {
            "anyOf": [{"type": "integer"}, {"type": "string"}, {"type": "object"}],
        }
        assert repair_json_loads(
            '{"a": 1}', schema=union_schema, deadline_ms=_GENEROUS_DEADLINE_MS
        ) == repair_json_loads('{"a": 1}', schema=union_schema)

        all_of_schema: dict[str, Any] = {
            "allOf": [{"properties": {"y": {"type": "integer"}}}, {"type": "object"}],
        }
        assert repair_json_loads(
            '{"y": "7"}', schema=all_of_schema, deadline_ms=_GENEROUS_DEADLINE_MS
        ) == repair_json_loads('{"y": "7"}', schema=all_of_schema)


class TestEnumSuggestionDeadline:
    """The enum suggestion loop honors ``deadline_ms``: both axes are bounded
    — a forced clock read per member, and the clock's remaining budget handed
    to each jaro-winkler comparison — and an expired clock raises rather than
    falling out as a silent ``None`` suggestion that would mask the timeout as
    a plain data error. The wide-enum pin below measures the calling thread's
    CPU time (``loop_harness.min_thread_cpu_ms``) against a generous 50ms
    ceiling for a 5ms budget: a saturated runner stretches wall without
    touching CPU, while a full 2000-member walk burns ~1150ms of CPU."""

    _WIDE_ENUM = [("a" * 1500) + str(i) for i in range(2000)]

    @pytest.mark.timing
    def test_the_reported_wide_enum_raises_within_the_budget(self) -> None:
        def fire() -> None:
            with pytest.raises(TimeoutError, match="deadline"):
                repair_json_loads(
                    json.dumps("b" * 1500),
                    schema={"enum": self._WIDE_ENUM},
                    deadline_ms=5,
                )

        cpu_ms = min_thread_cpu_ms(fire, samples=3)
        assert cpu_ms < 50.0, (
            f"the wide-enum walk burned {cpu_ms:.0f}ms of CPU past a 5ms budget "
            "(a full 2000-member walk is ~1150ms CPU): the suggestion loop stopped "
            "checking the deadline"
        )

    def test_a_budget_expired_before_the_enum_still_raises(self) -> None:
        # Expiry before the loop and expiry inside it must BOTH raise (a
        # pre-loop-expired clock that returned None would surface the miss as
        # "does not match enum" — masking the timeout).
        with pytest.raises(TimeoutError, match="deadline"):
            repair_json_loads(
                json.dumps("b" * 1500),
                schema={"enum": self._WIDE_ENUM},
                deadline_ms=_EXPIRED_DEADLINE_MS,
            )

    @pytest.mark.timing
    def test_a_long_enum_member_aborts_on_deadline(self) -> None:
        # The one-very-long-comparison axis: the remaining-budget handoff
        # into jaro_winkler bounds the member's materialization and scan.
        # The member is sized so its own materialization must overrun a
        # 5ms budget (measured: TimeoutError at ~6-8ms; a 10^6-char member
        # sometimes fits the budget and answers the plain miss, which is
        # the bound working, not failing). The miss sits where the
        # suggestion loop runs — an object property's enum, the path that
        # scores members.

        schema = {
            "type": "object",
            "properties": {"c": {"enum": ["a" * 10**7]}},
            "required": ["c"],
        }

        # No wall band here: the member's materialization (an allocator-bound
        # 10 MB str) is itself what the 5 ms budget trips on, so on a loaded
        # runner the bounded wall (measured 121-475 ms under saturation) is
        # dominated by allocation slowdown and overlaps the unbounded scan
        # (183-337 ms) -- no ceiling separates "aborted at the handoff" from
        # "aborted after the scan". What remains proven is the deadline
        # contract on this axis: the abort fires and names the deadline
        # rather than masking the timeout.
        with pytest.raises(TimeoutError, match="deadline"):
            repair_json_loads('{"c": "b"}', schema=schema, deadline_ms=5)

    def test_an_affordable_enum_suggests_identically_armed_or_not(self) -> None:
        # The suggestion-hint path is byte-identical with the clock armed
        # and unarmed: the remaining-budget handoff only ever cuts work at
        # real expiry, so a healthy enum cannot tell the difference (the
        # exact suggestion string is pinned both spellings).
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"color": {"type": "string", "enum": ["blue", "green"]}},
            "required": ["color"],
        }
        expected = "Did you mean 'blue'?"
        with pytest.raises(ValueError, match=re.escape(expected)):
            repair_json_loads('{"color": "blu"}', schema=schema)
        with pytest.raises(ValueError, match=re.escape(expected)):
            repair_json_loads(
                '{"color": "blu"}', schema=schema, deadline_ms=_GENEROUS_DEADLINE_MS
            )

    def test_an_empty_enum_misses_plainly(self) -> None:
        # No members, nothing to score, and no deadline interaction: the
        # loop body never runs, so the miss is the plain refusal (the
        # top-level scalar shape answers from the crate's own enum
        # validation; the object-property shape is the suggestion loop's).
        schema = {
            "type": "object",
            "properties": {"c": {"enum": []}},
            "required": ["c"],
        }
        with pytest.raises(ValueError, match="does not match enum"):
            repair_json_loads('{"c": "x"}', schema=schema, deadline_ms=_GENEROUS_DEADLINE_MS)


class TestEnumErrorMessageMemberCap:
    """The enum miss's rendered member list is capped so a top-level scalar
    enum miss never renders every member into the exception message (2000
    members x 1500 chars would otherwise produce a ~3MB error string).

    The cap lives in the jsonschema crate's own enum message formatter
    (`MAX_DISPLAYED_ENUM_VARIANTS` = 3: the first two members rendered in
    full, then "or N other candidates"): the rendered message stays ~3.0 KB,
    flat in the member count. Both axes are pinned: the count axis (the
    message cannot grow with the member list) and the byte-identity of a
    normal small enum's message (three or fewer members render whole, in the
    crate's "a, b or c" shape)."""

    _MEMBERS = [("m" + str(i)) + ("x" * 1500) for i in range(2000)]

    def test_the_reported_wide_enum_message_stays_bounded(self) -> None:
        # 2000 members x 1500 chars: the pre-cap projection is ~3MB; the
        # measured message is ~3.0KB (two rendered members + the
        # candidate-count tail). The 10KB gate sits >3x above the measured
        # band and far under the uncapped shape.
        with pytest.raises(ValueError) as excinfo:
            repair_json_loads(json.dumps("zzz-not-a-member"), schema={"enum": self._MEMBERS})
        assert len(str(excinfo.value)) < 10_000

    def test_the_message_length_is_flat_in_the_member_count(self) -> None:
        # The count axis: doubling the members cannot double the message
        # (only the two rendered members are full-length; the rest is the
        # one candidate count).
        wide = {"enum": self._MEMBERS}
        wider = {"enum": self._MEMBERS * 2}
        with pytest.raises(ValueError) as first:
            repair_json_loads(json.dumps("zzz-not-a-member"), schema=wide)
        with pytest.raises(ValueError) as second:
            repair_json_loads(json.dumps("zzz-not-a-member"), schema=wider)
        assert len(str(second.value)) < 2 * len(str(first.value))

    def test_the_tail_names_the_undisplayed_count(self) -> None:
        # The cap's spelling: the undisplayed members are counted, never
        # rendered (1998 of 2000).
        with pytest.raises(ValueError) as excinfo:
            repair_json_loads(json.dumps("zzz-not-a-member"), schema={"enum": self._MEMBERS})
        assert "or 1998 other candidates" in str(excinfo.value)

    def test_a_normal_small_enum_message_is_byte_identical(self) -> None:
        # The cap's other side: three members render whole, in the crate's
        # "a, b or c" shape, byte-for-byte what the uncapped formatter
        # said (pinned exactly, so a formatter change is a reviewed event).
        # The operand is the document's own value (the schema path re-validates
        # the strict fast path's scalar rather than substituting the repair
        # parser's Str("") sentinel).
        with pytest.raises(ValueError) as excinfo:
            repair_json_loads(json.dumps("zzz"), schema={"enum": ["alpha", "beta", "gamma"]})
        assert str(excinfo.value) == '"zzz" is not one of "alpha", "beta" or "gamma"'

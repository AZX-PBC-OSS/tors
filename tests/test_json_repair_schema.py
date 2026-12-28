"""Schema-guided repair corpus ported from json_repair to tors.

Provenance: json_repair by Stefano Baccianella (MIT),
https://github.com/mangiucugna/json_repair, commit
251d141786d0f6ff561f6ec04d90188a338e2470 (= 0.63.4).
Upstream source: json_repair's tests/test_schema_guided_parse.py
at commit 251d141.
Contract: design-json-repair-port.md sections 4, 6, 8, 9.

Mapping: ``repair_json(raw, schema=s, skip_json_loads=True, return_objects=True)``
is ``tors.repair_json_loads(raw, schema=s, skip_json_loads=True)``;
``schema_repair_mode="salvage"`` is ``salvage=True`` (default is standard).
``logging=`` variants, pydantic-model schemas, and monkeypatched internals are
never ported (design section 9).
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from tors import repair_json, repair_json_diagnostics, repair_json_loads

# The beyond-u64 integer spelling the refusal tests share (10**25: far
# past u64::MAX, and lossy in f64 — 1e25's neighbors step by 2**20).
_BIG = 10**25


class TestSchemaStandard:
    def test_missing_value_type_defaults(self) -> None:
        # Upstream: test_schema_guides_missing_value_type_defaults.
        schema = {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "count": {"type": "integer"},
                "ratio": {"type": "number"},
                "flag": {"type": "boolean"},
                "items": {"type": "array", "items": {"type": "string"}},
                "payload": {"type": "object"},
                "nothing": {"type": "null"},
            },
            "required": ["text", "count", "ratio", "flag", "items", "payload", "nothing"],
        }
        raw = '{ "text": , "count": , "ratio": , "flag": , "items": , "payload": , "nothing": }'
        assert repair_json_loads(raw, schema=schema, skip_json_loads=True) == {
            "text": "",
            "count": 0,
            "ratio": 0,
            "flag": False,
            "items": [],
            "payload": {},
            "nothing": None,
        }

    def test_missing_required_property_raises(self) -> None:
        # Upstream: test_schema_missing_required_property_raises.
        schema = {
            "type": "object",
            "properties": {"required_value": {"type": "integer", "default": 1}},
            "required": ["required_value"],
        }
        with pytest.raises(ValueError, match="Missing required properties"):
            repair_json_loads("{}", schema=schema, skip_json_loads=True)

    def test_optional_default_is_inserted(self) -> None:
        # Upstream: test_schema_optional_default_is_inserted.
        schema = {"type": "object", "properties": {"note": {"type": "string", "default": "n/a"}}}
        assert repair_json_loads("{}", schema=schema, skip_json_loads=True) == {"note": "n/a"}

    def test_wide_object_defaults_append_in_schema_order(self) -> None:
        # Past the parser's linear object threshold (32 members): member
        # order survives and every absent default is inserted once.
        width = 40
        properties: dict[str, Any] = {f"k{i}": {"type": "integer"} for i in range(width)}
        properties.update({f"extra{i}": {"type": "integer", "default": i} for i in range(width)})
        schema = {
            "type": "object",
            "properties": properties,
            "required": [f"k{i}" for i in range(width)],
        }
        raw = "{" + ", ".join(f'"k{i}": {i}' for i in range(width)) + "}"
        repaired = repair_json_loads(raw, schema=schema, skip_json_loads=True)
        assert list(repaired) == [f"k{i}" for i in range(width)] + [
            f"extra{i}" for i in range(width)
        ]
        assert repaired["extra0"] == 0
        assert repaired[f"extra{width - 1}"] == width - 1

    def test_missing_required_message_keeps_schema_order_past_the_linear_threshold(self) -> None:
        width = 40
        names = [f"k{i}" for i in range(width)]
        schema = {
            "type": "object",
            "properties": {name: {"type": "integer"} for name in names},
            "required": names,
        }
        raw = (
            "{"
            + ", ".join(f'"{name}": {i}' for i, name in enumerate(names) if i not in (7, width - 1))
            + "}"
        )
        with pytest.raises(ValueError, match=r"Missing required properties at \$: k7, k39"):
            repair_json_loads(raw, schema=schema, skip_json_loads=True)

    def test_salvage_set_like_object_collapses_duplicates_on_a_wide_set(self) -> None:
        width = 40
        items = [f"'k{i}'" for i in range(width)] + ["'k3'"]
        raw = "{" + ", ".join(items) + "}"
        repaired = repair_json_loads(
            raw, schema={"type": "object"}, salvage=True, skip_json_loads=True
        )
        assert list(repaired) == [f"k{i}" for i in range(width)]
        assert all(value is None for value in repaired.values())

    def test_applies_to_valid_json_coerces_scalars(self) -> None:
        # Upstream: test_schema_applies_to_valid_json_without_skip_json_loads.
        schema = {
            "type": "object",
            "properties": {"value": {"type": "integer"}},
            "required": ["value"],
        }
        assert repair_json_loads('{"value": "1"}', schema=schema) == {"value": 1}
        assert repair_json_loads('"1"', schema={"type": "integer"}) == 1
        assert repair_json_loads("true", schema={"type": "string"}) == ""

    def test_pattern_mismatch_raises(self) -> None:
        # Upstream: test_schema_applies_to_valid_json_without_skip_json_loads.
        # Tors enforces pattern via its validator; loose match may need tightening at red-green.
        with pytest.raises(ValueError, match="pattern|does not match"):
            repair_json_loads('"bbb"', schema={"type": "string", "pattern": "^a+$"})

    def test_unwraps_double_serialized_object_standard(self) -> None:
        # Upstream: test_schema_unwraps_double_serialized_object_in_all_modes.
        schema = {
            "type": "object",
            "properties": {
                "summary": {
                    "type": "object",
                    "properties": {
                        "verdict": {"type": "string"},
                        "confidence": {"type": "string"},
                    },
                    "required": ["verdict", "confidence"],
                }
            },
            "required": ["summary"],
        }
        raw = '{"summary": "{\\"verdict\\": \\"malicious\\", \\"confidence\\": \\"high\\"}"}'
        assert repair_json_loads(raw, schema=schema, salvage=False) == {
            "summary": {"verdict": "malicious", "confidence": "high"}
        }

    def test_malformed_double_serialized_object_standard_raises(self) -> None:
        # Upstream: test_schema_salvage_repairs_malformed_double_serialized_object_string.
        schema = {
            "type": "object",
            "properties": {
                "summary": {
                    "type": "object",
                    "properties": {
                        "verdict": {"type": "string"},
                        "confidence": {"type": "string"},
                    },
                    "required": ["verdict", "confidence"],
                }
            },
            "required": ["summary"],
        }
        raw = '{"summary": "{verdict: malicious, confidence: high}"}'
        with pytest.raises(ValueError, match=r"Expected object at \$\.summary, got str\."):
            repair_json_loads(raw, schema=schema, salvage=False)

    def test_unwraps_double_serialized_array_standard(self) -> None:
        # Upstream: test_schema_unwraps_double_serialized_array_in_all_modes.
        schema = {
            "type": "object",
            "properties": {"items": {"type": "array", "items": {"type": "string"}}},
            "required": ["items"],
        }
        assert repair_json_loads('{"items": "[\\"a\\", \\"b\\"]"}', schema=schema) == {
            "items": ["a", "b"]
        }

    def test_malformed_double_serialized_array_standard_fallback(self) -> None:
        # Upstream: test_schema_salvage_repairs_malformed_double_serialized_array_string.
        schema = {
            "type": "object",
            "properties": {"items": {"type": "array", "items": {"type": "string"}}},
            "required": ["items"],
        }
        assert repair_json_loads('{"items": "[a, b]"}', schema=schema, salvage=False) == {
            "items": ["[a, b]"]
        }

    def test_object_string_unwrap_failures_preserved(self) -> None:
        # Upstream: test_schema_object_string_unwrap_preserves_existing_failures.
        schema = {
            "type": "object",
            "properties": {
                "summary": {
                    "type": "object",
                    "properties": {"verdict": {"type": "string"}},
                    "required": ["verdict"],
                }
            },
            "required": ["summary"],
        }
        with pytest.raises(ValueError, match=r"Expected object at \$\.summary, got str\."):
            repair_json_loads('{"summary": "not json"}', schema=schema)
        with pytest.raises(ValueError, match=r"Expected object at \$\.summary, got str\."):
            repair_json_loads('{"summary": "[1, 2]"}', schema=schema)

    def test_array_string_unwrap_fallbacks(self) -> None:
        # Upstream: test_schema_array_string_unwrap_preserves_existing_fallbacks.
        schema = {
            "type": "object",
            "properties": {"items": {"type": "array", "items": {"type": "string"}}},
            "required": ["items"],
        }
        assert repair_json_loads('{"items": "not json"}', schema=schema) == {"items": ["not json"]}
        assert repair_json_loads('{"items": "{\\"a\\": 1}"}', schema=schema) == {
            "items": ['{"a": 1}']
        }
        assert repair_json_loads('{"items": "{a: 1}"}', schema=schema, salvage=True) == {
            "items": ["{a: 1}"]
        }

    def test_prefixed_valid_json_preserved(self) -> None:
        # Upstream: test_schema_preserves_prefixed_valid_json_string_content.
        schema = {
            "type": "object",
            "properties": {
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "text": {"type": "string"},
                            "id": {"type": "integer"},
                        },
                        "required": ["text", "id"],
                        "additionalProperties": False,
                    },
                }
            },
            "required": ["items"],
        }
        raw = 'Preamble\n{"items": [{"text": "a\\n, extra: 1", "id": 8}]}'
        assert repair_json_loads(raw, schema=schema) == {
            "items": [{"text": "a\n, extra: 1", "id": 8}]
        }

    def test_empty_string_schema(self) -> None:
        # Upstream: test_schema_applies_to_valid_empty_string.
        assert repair_json_loads('""', schema={"type": "string"}) == ""

    def test_skip_json_loads_scalar_paths(self) -> None:
        # Upstream: test_schema_skip_json_loads_keeps_parser_path_for_scalars.
        assert repair_json_loads("True", schema={"type": "string"}, skip_json_loads=True) == ""
        with pytest.raises(ValueError, match="is not of type"):
            repair_json_loads('"1"', schema={"type": "integer"}, skip_json_loads=True)

    def test_defs_anyof_union_success_and_null_raise(self) -> None:
        # Upstream: test_schema_union_branch_keeps_root_defs_scope_during_repair.
        schema = {
            "$defs": {
                "Item": {
                    "type": "object",
                    "properties": {"name": {"type": "string", "pattern": "^example$"}},
                    "required": ["name"],
                }
            },
            "type": "object",
            "properties": {
                "value": {
                    "anyOf": [
                        {"type": "array", "items": {"$ref": "#/$defs/Item"}},
                        {"type": "null"},
                    ]
                }
            },
            "required": ["value"],
        }
        assert repair_json_loads('{"value": [{"name": "example"}],}', schema=schema) == {
            "value": [{"name": "example"}]
        }
        with pytest.raises(ValueError, match="Expected null"):
            repair_json_loads('{"value": [{"name": "invalid"}],}', schema=schema)

    def test_type_union_maxlength_applies_per_branch(self) -> None:
        # A type-union schema validates each branch with ITS OWN compiled
        # validator: the branches are cached per type kind and must never
        # share validators, so the string branch's maxLength validator
        # cannot reject the integer branch with ``42 is not of type
        # "string"``. maxLength does not apply to integers: the integer
        # branch passes, and the string branch's own invalid values still
        # raise the ordinary ValueError.
        schema = {
            "type": "object",
            "properties": {
                "a": {"type": ["string", "integer"], "maxLength": 1},
                "b": {"type": "integer"},
            },
        }
        assert repair_json_loads('{"a": 42, "b": "7"}', schema=schema) == {
            "a": 42,
            "b": 7,
        }
        with pytest.raises(ValueError):
            repair_json_loads('{"a": "toolong"}', schema=schema)

    def test_circular_ref_raises(self) -> None:
        # Upstream: test_schema_circular_ref_raises_definition_error.
        schema = {"$ref": "#/definitions/a", "definitions": {"a": {"$ref": "#/definitions/a"}}}
        with pytest.raises(ValueError, match=r"Circular \$ref detected"):
            repair_json_loads("{}", schema=schema)

    def test_non_string_ref_raises(self) -> None:
        # Upstream: test_schema_non_string_ref_raises_definition_error.
        with pytest.raises(ValueError, match=r"\$ref must be a string"):
            repair_json_loads("{}", schema={"$ref": 123})

    def test_unresolvable_ref_raises(self) -> None:
        # No direct upstream fn; pinned by design section 8 catalog entry.
        schema = {"$ref": "#/definitions/missing"}
        with pytest.raises(ValueError, match=r"Unresolvable \$ref"):
            repair_json_loads("{}", schema=schema)

    def test_deep_allof_raises(self) -> None:
        # Upstream: test_deep_allof_schema_raises_value_error_instead_of_recursion_error.
        schema: dict = {"type": "object", "properties": {"value": {"type": "string"}}}
        for _ in range(550):
            schema = {"allOf": [schema]}
        with pytest.raises(ValueError, match="schema recursion depth"):
            repair_json_loads('{"value": "ok"}', schema=schema)

    def test_deep_properties_raises(self) -> None:
        # Upstream: test_deep_properties_schema_raises_value_error_instead_of_recursion_error.
        schema2: dict = {"type": "string"}
        for depth in range(550):
            schema2 = {"type": "object", "properties": {f"level_{depth}": schema2}}
        with pytest.raises(ValueError, match="schema recursion depth"):
            repair_json_loads("{}", schema=schema2)

    def test_date_prenormalization_never_breaks_enum_validity(self) -> None:
        # The F-2 class (normalize_keys states the invariant for itself:
        # "a rename that would break validity is skipped"): the date
        # pre-normalization rewrote "March 5, 2024" -> "2024-03-05"
        # BEFORE validation, so an enum pinning the RAW spelling failed
        # on the rewritten one ("is not one of"). A schema-valid input
        # must validate: the enum stays intact on the raw spelling.
        schema = {"type": "string", "format": "date", "enum": ["March 5, 2024"]}
        assert repair_json_loads('"March 5, 2024"', schema=schema) == "March 5, 2024"

    def test_date_prenormalization_never_breaks_pattern_validity(self) -> None:
        # The same class, pattern side: "13/05/2024" was rewritten to
        # the canonical "2024-05-13", which the node's own pattern
        # (^dd/mm/yyyy) refuses. The rewrite is accepted only when the
        # normalized value still validates (normalize_keys'
        # compatible-probe shape), so the raw spelling passes.
        schema = {
            "type": "string",
            "format": "date",
            "pattern": "^[0-9]{2}/[0-9]{2}/[0-9]{4}$",
        }
        assert repair_json_loads('"13/05/2024"', schema=schema) == "13/05/2024"

    def test_date_prenormalization_still_lands_in_the_enum(self) -> None:
        # The gate's other half: the probe reads the node's constraints
        # on the PROPOSED spelling, so a rewrite that LANDS in the enum
        # still fires (skipping on the enum's mere presence would strand
        # the raw spelling outside it).
        schema = {"type": "string", "format": "date", "enum": ["2024-03-05"]}
        assert repair_json_loads('"March 5, 2024"', schema=schema) == "2024-03-05"

    def test_date_prenormalization_unchanged_without_constraints(self) -> None:
        # The unconstrained format node: the canonicalizing rewrite
        # fires exactly as before the gate.
        schema = {"type": "string", "format": "date"}
        assert repair_json_loads('"March 5, 2024"', schema=schema) == "2024-03-05"

    def test_top_level_scalar_refusal_names_the_real_value(self) -> None:
        # The F-3 class: the repair parser's grammar skips top-level
        # digits outside containers, so a scalar the fast path refused
        # (the enum miss) fell through to the Str("") sentinel and the
        # final validate named "" (`"" is not of type "integer"`). The
        # refusal is re-run against the fast path's real scalar so the
        # message names it; the verdict is unchanged.
        schema = {"type": "integer", "enum": [1, 2]}
        with pytest.raises(ValueError, match='^5 is not one of'):
            repair_json_loads("5", schema=schema)

    def test_top_level_quoted_scalar_refusal_names_the_string(self) -> None:
        # The same class through the parser's inline-repair unwind: the
        # quoted scalar parses (the fast path refused the type), the
        # parser's schema-guided parse unwinds it to the sentinel, and
        # the message named "". It names the value now.
        with pytest.raises(ValueError, match='^"abc" is not of type "integer"$'):
            repair_json_loads('"abc"', schema={"type": "integer"})

    def test_over_f64_max_refusal_is_documented_and_named(self) -> None:
        # The >f64-max document: the schema-less spelling repairs to
        # `inf` (json_is_valid refuses the overflow), and schema mode
        # refuses with the non-finite message naming the real problem —
        # never the sentinel's `""`.
        with pytest.raises(ValueError, match="non-finite"):
            repair_json_loads("1e400", schema={"type": "number"})


class TestSchemaSalvage:
    def test_selects_first_matching_fragment(self) -> None:
        # Upstream: test_schema_salvage_selects_first_matching_top_level_fragment.
        schema = {
            "type": "object",
            "properties": {"name": {"type": "string"}, "age": {"type": "integer"}},
            "required": ["name", "age"],
        }
        raw = 'Here is an example: {"foo": 1}\n\nFinal answer:\n```json\n{"name": "Alice", "a'
        raw += 'ge": 30}\n```\n\nAlternative: {"name": "Bob", "age": 40}'
        assert repair_json_loads(raw, schema=schema, skip_json_loads=True, salvage=True) == {
            "name": "Alice",
            "age": 30,
        }

    def test_skips_list_fragment(self) -> None:
        # Upstream: test_schema_salvage_skips_list_fragment_before_matching_object.
        schema = {
            "type": "object",
            "properties": {"name": {"type": "string"}, "age": {"type": "integer"}},
            "required": ["name", "age"],
        }
        raw = 'The options are ["a", "b"].\n\n{"name": "Alice", "age": 30}'
        assert repair_json_loads(raw, schema=schema, skip_json_loads=True, salvage=True) == {
            "name": "Alice",
            "age": 30,
        }

    def test_standard_still_rejects_first_fragment(self) -> None:
        # Upstream: test_schema_standard_still_rejects_invalid_first_top_level_fragment.
        schema = {
            "type": "object",
            "properties": {"name": {"type": "string"}, "age": {"type": "integer"}},
            "required": ["name", "age"],
        }
        with pytest.raises(ValueError, match="Missing required properties"):
            repair_json_loads('{"foo": 1}\n{"name": "Alice", "age": 30}', schema=schema)

    def test_no_match_raises(self) -> None:
        # Upstream: test_schema_salvage_raises_when_no_top_level_fragment_matches.
        schema = {
            "type": "object",
            "properties": {"name": {"type": "string"}, "age": {"type": "integer"}},
            "required": ["name", "age"],
        }
        with pytest.raises(ValueError, match="Missing required properties"):
            repair_json_loads('{"foo": 1}\n{"bar": 2}', schema=schema, salvage=True)
        with pytest.raises(ValueError, match="Missing required properties"):
            repair_json_loads('{"foo": 1} trailing prose', schema=schema, salvage=True)
        with pytest.raises(ValueError, match="Missing required properties"):
            repair_json_loads('{"foo": 1} // trailing comment', schema=schema, salvage=True)
        with pytest.raises(ValueError, match="is not of type"):
            repair_json_loads("", schema=schema, skip_json_loads=True, salvage=True)

    def test_real_array_not_item_selected(self) -> None:
        # Upstream: test_schema_salvage_does_not_select_an_item_from_a_real_top_level_array.
        schema = {
            "type": "object",
            "properties": {"name": {"type": "string"}, "age": {"type": "integer"}},
            "required": ["name", "age"],
        }
        with pytest.raises(ValueError, match="Expected object"):
            repair_json_loads(
                '[{"foo": 1}, {"name": "Alice", "age": 30}]',
                schema=schema,
                skip_json_loads=True,
                salvage=True,
            )

    def test_drops_invalid_array_items(self) -> None:
        # Upstream: test_schema_salvage_mode_drops_invalid_array_items.
        schema = {
            "type": "object",
            "properties": {
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "integer"},
                            "score": {"type": "number"},
                        },
                        "required": ["id", "score"],
                    },
                }
            },
            "required": ["items"],
        }
        raw = '{"items":[{"id":1,"score":85.6},{"id":2,"score":"N/A"}]}'
        with pytest.raises(ValueError, match="Expected number"):
            repair_json_loads(raw, schema=schema, skip_json_loads=True, salvage=False)
        assert repair_json_loads(raw, schema=schema, skip_json_loads=True, salvage=True) == {
            "items": [{"id": 1, "score": 85.6}]
        }

    def test_min_items_enforced(self) -> None:
        # Upstream: test_schema_salvage_mode_still_enforces_min_items.
        schema = {"type": "array", "items": {"type": "integer"}, "minItems": 2}
        with pytest.raises(ValueError, match="minItems"):
            repair_json_loads('["1", "bad"]', schema=schema, skip_json_loads=True, salvage=True)

    def test_bogus_type_raises(self) -> None:
        # Upstream: test_schema_salvage_mode_does_not_hide_schema_definition_errors.
        # salvage mode: a broken schema is the caller's bug, never
        # salvageable data: the drop sites re-raise it.
        with pytest.raises(ValueError, match="Unsupported schema type bogus"):
            repair_json_loads(
                "[1]",
                schema={"type": "array", "items": {"type": "bogus"}},
                salvage=True,
                skip_json_loads=True,
            )

    def test_maps_list_to_object(self) -> None:
        # Upstream: test_schema_salvage_mode_maps_list_to_object_when_unambiguous.
        schema = {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["name", "tags"],
        }
        with pytest.raises(ValueError, match="Expected object"):
            repair_json_loads('["hello", ["a", "b"]]', schema=schema, skip_json_loads=True)
        assert repair_json_loads(
            '["hello", ["a", "b"]]', schema=schema, skip_json_loads=True, salvage=True
        ) == {"name": "hello", "tags": ["a", "b"]}

    def test_mapping_rejects_length_mismatch(self) -> None:
        # Upstream: test_schema_salvage_mode_mapping_rejects_length_mismatch.
        schema = {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["name", "tags"],
        }
        with pytest.raises(ValueError, match="Expected object"):
            repair_json_loads('["hello"]', schema=schema, skip_json_loads=True, salvage=True)

    def test_mapping_rejects_type_mismatch(self) -> None:
        # Upstream: test_schema_salvage_mode_mapping_rejects_type_mismatch.
        schema = {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["name", "tags"],
        }
        with pytest.raises(ValueError, match="Expected object"):
            repair_json_loads('[["a", "b"], "hello"]', schema=schema, salvage=True)

    def test_set_like_members_to_null(self) -> None:
        # Upstream: test_schema_salvage_mode_maps_set_like_object_members_to_null_valued_keys.
        schema = {"type": "object"}
        with pytest.raises(ValueError, match="Expected object"):
            repair_json_loads('{"a", "b"}', schema=schema, skip_json_loads=True, salvage=False)
        assert repair_json_loads(
            '{"a", "b"}', schema=schema, skip_json_loads=True, salvage=True
        ) == {
            "a": None,
            "b": None,
        }
        assert repair_json('{"a", "b"}', schema=schema, skip_json_loads=True, salvage=True) == (
            '{"a": null, "b": null}'
        )

    def test_mixed_object_array_keeps_array(self) -> None:
        # Upstream: test_schema_salvage_mode_set_like_members_do_not_override_mixed_object_array.
        schema = {"type": ["object", "array"], "items": {"type": "string"}}
        assert repair_json_loads(
            '{"a", "b"}', schema=schema, skip_json_loads=True, salvage=True
        ) == [
            "a",
            "b",
        ]
        assert repair_json('{"a", "b"}', schema=schema, skip_json_loads=True, salvage=True) == (
            '["a", "b"]'
        )

    def test_boolean_schema_required_raises(self) -> None:
        # Upstream: test_schema_salvage_mode_missing_required_boolean_schema_still_raises.
        schema = {"type": "object", "properties": {"payload": True}, "required": ["payload"]}
        with pytest.raises(ValueError, match="Missing required properties"):
            repair_json_loads("{}", schema=schema, salvage=True)

    def test_root_unwrap_and_required_array_fill(self) -> None:
        # Upstream: test_schema_salvage_mode_unwraps_root_single_item_
        # array_and_fills_required_array.
        schema = {
            "type": "object",
            "properties": {
                "type": {"const": "food_sport_card"},
                "content": {
                    "type": "object",
                    "required": ["food", "sports"],
                    "properties": {
                        "food": {"type": "array", "items": {"type": "string"}},
                        "sports": {"type": "array", "items": {"type": "string"}},
                    },
                },
            },
            "required": ["type", "content"],
        }
        raw = '[{"type": "food_sport_card", "content": {"food": ["mantou"]}}]'
        with pytest.raises(ValueError, match=r"Expected object at \$, got list\."):
            repair_json_loads(raw, schema=schema, salvage=False)
        assert repair_json_loads(raw, schema=schema, salvage=True) == {
            "type": "food_sport_card",
            "content": {"food": ["mantou"], "sports": []},
        }

    def test_fills_required_with_safe_inference(self) -> None:
        # Upstream: test_schema_salvage_mode_fills_required_with_safe_inference_sources.
        schema = {
            "type": "object",
            "properties": {
                "from_default": {"default": "x"},
                "from_const": {"const": 7},
                "from_enum": {"enum": ["first", "second"]},
                "from_array_shape": {"items": {"type": "integer"}},
                "from_object_shape": {"properties": {"nested": {"type": "string"}}},
            },
            "required": [
                "from_default",
                "from_const",
                "from_enum",
                "from_array_shape",
                "from_object_shape",
            ],
        }
        assert repair_json_loads("{}", schema=schema, salvage=True) == {
            "from_default": "x",
            "from_const": 7,
            "from_enum": "first",
            "from_array_shape": [],
            "from_object_shape": {},
        }

    def test_missing_required_without_property_schema_raises(self) -> None:
        # Upstream: test_schema_salvage_mode_missing_required_without_property_schema_still_raises.
        schema = {"type": "object", "properties": {}, "required": ["missing"]}
        with pytest.raises(ValueError, match="Missing required properties"):
            repair_json_loads("{}", schema=schema, salvage=True)

    def test_missing_required_scalar_raises(self) -> None:
        # Upstream: test_schema_salvage_mode_missing_required_scalar_still_raises.
        schema = {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        }
        with pytest.raises(ValueError, match="Missing required properties"):
            repair_json_loads("[{}]", schema=schema, salvage=True)


class TestRefEscapesAndUnions:
    """$ref pointer escapes, union degenerate forms, tuple validation."""

    def test_ref_pointer_escapes_unescape_in_order(self) -> None:
        # `~1` (slash) before `~0` (tilde): upstream's unescape order. The
        # defs carry literal "a/b" and "a~b" keys.
        schema: dict[str, Any] = {
            "$defs": {"a/b": {"type": "integer"}, "a~b": {"type": "string"}},
            "type": "object",
            "properties": {
                "n": {"$ref": "#/$defs/a~1b"},
                "s": {"$ref": "#/$defs/a~0b"},
            },
            "required": ["n", "s"],
        }
        raw = '{"n": "42", "s": 5}'
        assert repair_json_loads(raw, schema=schema) == {"n": 42, "s": "5"}

    def test_empty_one_of_and_type_list_both_raise(self) -> None:
        # Degenerate unions: both validators reject the schema itself at
        # the API level (upstream: Python jsonschema's wording; tors: the
        # Rust crate's): the §8 validation-boundary divergence class, so
        # the pin is the shared raise, not the message. ("No schema
        # matched the value" is repair_value's internal spelling, reached
        # only when a validator lets the schema through.)
        for schema in ({"oneOf": []}, {"type": []}):
            with pytest.raises(ValueError):
                repair_json_loads("1", schema=schema, skip_json_loads=True)

    def test_allof_enum_chain_folds(self) -> None:
        # allOf members apply conjunctively: the enum rides the type.
        schema: dict[str, Any] = {"allOf": [{"type": "string"}, {"enum": ["red", "green"]}]}
        assert repair_json_loads('"red"', schema=schema) == "red"
        with pytest.raises(ValueError):
            repair_json_loads("5", schema=schema)

    def test_winning_union_branch_keeps_nested_repair_diagnostics(self) -> None:
        # The first branch remaps and coerces successfully, then fails its
        # required-property gate. The second branch starts from the original
        # nested object, and only its winning repairs reach the diagnostics.
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {
                "payload": {
                    "anyOf": [
                        {
                            "type": "object",
                            "properties": {
                                "a": {"type": "integer"},
                                "missing": {"type": "string"},
                            },
                            "required": ["a", "missing"],
                            "additionalProperties": False,
                        },
                        {
                            "type": "object",
                            "properties": {"a": {"type": "string"}},
                            "required": ["a"],
                            "additionalProperties": False,
                        },
                    ]
                }
            },
            "required": ["payload"],
        }

        repaired, diags = repair_json_diagnostics('{"payload": {"A": 1}}', schema=schema)

        assert repaired == {"payload": {"a": "1"}}
        assert [(d["action"], d["path"], d["to"]) for d in diags] == [
            ("remap_key", "$.payload.A", "a"),
            ("coerce", "$.payload.a", "1"),
        ]

    def test_draft07_tuple_items_with_additional_items(self) -> None:
        # Draft-07 tuple form: fixed-position schemas plus additionalItems
        # for the tail; validation enforces both (additionalItems: false
        # drops the tail in the repair parser, pinned natively).
        schema: dict[str, Any] = {
            "type": "array",
            "items": [{"type": "integer"}, {"type": "string"}],
            "additionalItems": {"type": "boolean"},
        }
        raw = '[1, "x", true, false]'
        assert repair_json_loads(raw, schema=schema, skip_json_loads=True) == [
            1,
            "x",
            True,
            False,
        ]
        with pytest.raises(ValueError):
            repair_json_loads('["no", "x"]', schema=schema, skip_json_loads=True)


class TestSchemaDraftDeclarations:
    """Explicit draft declarations bind root and subschema validation."""

    DRAFT4 = "http://json-schema.org/draft-04/schema#"
    DRAFT7 = "http://json-schema.org/draft-07/schema#"
    DRAFT2020 = "https://json-schema.org/draft/2020-12/schema"

    def test_draft07_tuple_items_with_explicit_schema(self) -> None:
        schema: dict[str, Any] = {
            "$schema": self.DRAFT7,
            "type": "array",
            "items": [{"type": "integer"}, {"type": "string"}],
            "additionalItems": False,
        }
        assert repair_json_loads('[1, "x"]', schema=schema) == [1, "x"]
        assert repair_json_loads('[1, "x", true]', schema=schema, skip_json_loads=True) == [
            1,
            "x",
        ]
        with pytest.raises(ValueError):
            repair_json_loads('["no", "x"]', schema=schema, skip_json_loads=True)

    def test_draft07_dependencies_with_explicit_schema(self) -> None:
        schema: dict[str, Any] = {
            "$schema": self.DRAFT7,
            "type": "object",
            "properties": {
                "credit_card": {"type": "integer"},
                "billing_address": {"type": "string"},
            },
            "dependencies": {"credit_card": ["billing_address"]},
        }
        assert repair_json_loads(
            '{"credit_card": 1, "billing_address": "x"}', schema=schema
        ) == {"credit_card": 1, "billing_address": "x"}
        with pytest.raises(ValueError):
            repair_json_loads('{"credit_card": 1}', schema=schema, skip_json_loads=True)

    def test_draft07_anyof_branch_keeps_tuple_items(self) -> None:
        schema: dict[str, Any] = {
            "$schema": self.DRAFT7,
            "anyOf": [
                {
                    "type": "array",
                    "items": [{"type": "integer"}, {"type": "string"}],
                    "additionalItems": False,
                }
            ],
        }
        assert repair_json_loads('[1, "x"]', schema=schema, skip_json_loads=True) == [1, "x"]
        with pytest.raises(ValueError):
            repair_json_loads('["no", "x"]', schema=schema, skip_json_loads=True)

    def test_draft04_boolean_exclusive_minimum_and_dependencies(self) -> None:
        schema: dict[str, Any] = {
            "$schema": self.DRAFT4,
            "type": "object",
            "properties": {
                "count": {
                    "type": "integer",
                    "minimum": 5,
                    "exclusiveMinimum": True,
                },
                "credit_card": {"type": "integer"},
                "billing_address": {"type": "string"},
            },
            "dependencies": {"credit_card": ["billing_address"]},
        }
        assert repair_json_loads('{"count": 6}', schema=schema) == {"count": 6}
        with pytest.raises(ValueError):
            repair_json_loads('{"count": 5}', schema=schema, skip_json_loads=True)
        assert repair_json_loads(
            '{"credit_card": 1, "billing_address": "x"}', schema=schema
        ) == {"credit_card": 1, "billing_address": "x"}
        with pytest.raises(ValueError):
            repair_json_loads('{"credit_card": 1}', schema=schema, skip_json_loads=True)

    def test_draft04_anyof_branch_keeps_boolean_exclusive_minimum(self) -> None:
        schema: dict[str, Any] = {
            "$schema": self.DRAFT4,
            "anyOf": [
                {
                    "type": "object",
                    "properties": {
                        "count": {
                            "type": "integer",
                            "minimum": 5,
                            "exclusiveMinimum": True,
                        }
                    },
                    "required": ["count"],
                }
            ],
        }
        assert repair_json_loads('{"count": 6}', schema=schema, skip_json_loads=True) == {
            "count": 6
        }
        with pytest.raises(ValueError):
            repair_json_loads('{"count": 5}', schema=schema, skip_json_loads=True)

    def test_draft04_type_union_branches_keep_boolean_exclusive_minimum(self) -> None:
        schema: dict[str, Any] = {
            "$schema": self.DRAFT4,
            "type": "object",
            "properties": {
                "count": {
                    "type": ["integer", "number"],
                    "minimum": 5,
                    "exclusiveMinimum": True,
                }
            },
            "required": ["count"],
        }
        assert repair_json_loads('{"count": 6}', schema=schema, skip_json_loads=True) == {
            "count": 6
        }
        with pytest.raises(ValueError):
            repair_json_loads('{"count": 5}', schema=schema, skip_json_loads=True)

    @pytest.mark.parametrize(
        ("root_draft", "embedded_draft"),
        [(DRAFT7, DRAFT2020), (DRAFT2020, DRAFT7)],
        ids=["draft07-root", "draft2020-root"],
    )
    def test_embedded_resource_keeps_its_own_tuple_draft(
        self, root_draft: str, embedded_draft: str
    ) -> None:
        schema: dict[str, Any] = {
            "$schema": root_draft,
            "anyOf": [
                {
                    "$id": "urn:example:embedded-sequence",
                    "$schema": embedded_draft,
                    "type": "array",
                    "items": [{"type": "integer"}, {"type": "string"}],
                    "additionalItems": False,
                }
            ],
        }
        assert repair_json_loads('[1, "x"]', schema=schema, skip_json_loads=True) == [1, "x"]
        with pytest.raises(ValueError):
            repair_json_loads('[1, {}]', schema=schema, skip_json_loads=True)

    @pytest.mark.parametrize(
        ("root_draft", "embedded_draft", "exclusive_minimum"),
        [(DRAFT2020, DRAFT4, True), (DRAFT4, DRAFT2020, 5)],
        ids=["draft04-embedded", "draft2020-embedded"],
    )
    def test_embedded_resource_draft_reaches_nested_type_union_branches(
        self, root_draft: str, embedded_draft: str, exclusive_minimum: bool | int
    ) -> None:
        schema: dict[str, Any] = {
            "$schema": root_draft,
            "anyOf": [
                {
                    "$id": "urn:example:embedded-object",
                    "$schema": embedded_draft,
                    "type": "object",
                    "properties": {
                        "count": {
                            "type": ["integer", "number"],
                            "minimum": 5,
                            "exclusiveMinimum": exclusive_minimum,
                        }
                    },
                    "required": ["count"],
                }
            ],
        }
        assert repair_json_loads('{"count": 6}', schema=schema, skip_json_loads=True) == {
            "count": 6
        }
        with pytest.raises(ValueError):
            repair_json_loads('{"count": 5}', schema=schema, skip_json_loads=True)

    def test_embedded_resource_draft_preserves_root_ref_scope(self) -> None:
        schema: dict[str, Any] = {
            "$schema": self.DRAFT2020,
            "$defs": {"PositiveInteger": {"type": "integer", "minimum": 1}},
            "anyOf": [
                {
                    "$id": "urn:example:embedded-draft04-object",
                    "$schema": self.DRAFT4,
                    "type": "object",
                    "properties": {
                        "payload": {
                            "type": ["object", "null"],
                            "properties": {
                                "count": {"$ref": "#/$defs/PositiveInteger"}
                            },
                            "required": ["count"],
                        }
                    },
                    "required": ["payload"],
                }
            ],
        }
        assert repair_json_loads(
            '{"payload": {"count": 2}}', schema=schema, skip_json_loads=True
        ) == {"payload": {"count": 2}}
        with pytest.raises(ValueError):
            repair_json_loads(
                '{"payload": {"count": 0}}', schema=schema, skip_json_loads=True
            )


class TestConstrainedBigintRefusal:
    """A constrained schema position carrying an integer beyond u64 must not
    silently narrow to f64, whose neighbors alias — ``enum: [10**25, 10**25 + 10**10]``
    accepted ``10**25 + 5`` and ``minimum: 10**25`` accepted ``10**25 - 1``
    (silent wrong-accept). The fail-closed contract: the schema refuses with
    a catchable ``ValueError`` naming the position's JSON pointer, at any
    depth, ``allOf``/``$ref``-reachable positions included. Honest integers
    (the exact i64/u64 span), floats, and the document's own huge integers
    are untouched.
    """

    POINTER_CASES = [
        ("enum", {"enum": [_BIG, 3]}, "/enum/0"),
        ("const", {"const": _BIG}, "/const"),
        ("minimum", {"minimum": _BIG}, "/minimum"),
        ("maximum", {"maximum": _BIG}, "/maximum"),
        ("exclusiveMinimum", {"exclusiveMinimum": _BIG}, "/exclusiveMinimum"),
        ("exclusiveMaximum", {"exclusiveMaximum": _BIG}, "/exclusiveMaximum"),
        ("multipleOf", {"multipleOf": _BIG}, "/multipleOf"),
    ]

    def test_every_constrained_position_refuses_naming_the_pointer(self) -> None:
        for _keyword, schema, pointer in self.POINTER_CASES:
            with pytest.raises(ValueError, match=f"Schema constraint at {pointer}\\b"):
                repair_json_loads("5", schema=schema)

    def test_nested_all_of_and_ref_reachable_positions_refuse(self) -> None:
        # properties-nested: the pointer is the full path.
        schema = {
            "type": "object",
            "properties": {"x": {"minimum": _BIG}},
        }
        with pytest.raises(ValueError, match=r"Schema constraint at /properties/x/minimum\b"):
            repair_json_loads('{"x": 5}', schema=schema)
        # allOf-reachable: the fold's members are tree nodes.
        schema = {"allOf": [{"maximum": _BIG}]}
        with pytest.raises(ValueError, match=r"Schema constraint at /allOf/0/maximum\b"):
            repair_json_loads("5", schema=schema)
        # $ref-reachable: $defs targets live in the root tree, so the walk
        # finds what the ref resolves to; the pointer names the def
        # position.
        schema = {
            "$defs": {"big": {"enum": [_BIG]}},
            "oneOf": [{"$ref": "#/$defs/big"}],
        }
        with pytest.raises(ValueError, match=r"Schema constraint at /\$defs/big/enum/0\b"):
            repair_json_loads(str(_BIG), schema=schema)

    def test_the_refusal_fires_before_any_repair_or_salvage(self) -> None:
        # The gate runs where the schema enters, so the refusal is total:
        # every spelling raises, valid input or not, salvage mode or not.
        schema = {"minimum": _BIG}
        for call in (
            lambda: repair_json("5", schema=schema),
            lambda: repair_json_loads("5", schema=schema),
            lambda: repair_json_diagnostics("5", schema=schema),
            lambda: repair_json_loads("5", schema=schema, salvage=True),
            lambda: repair_json_loads(str(_BIG), schema=schema),  # even a matching value
        ):
            with pytest.raises(ValueError, match=r"/minimum\b"):
                call()

    def test_honest_in_range_values_never_refuse(self) -> None:
        # 10**18 is past f64's exact-integer grid but inside u64: exactly
        # what the gate must keep admitting, exactly.
        assert repair_json_loads(str(10**18), schema={"enum": [10**18]}) == 10**18
        # The u64 lane is exact: 2**63 (past i64, inside u64) as a minimum
        # rejects 2**63 - 1 — the honesty the gate protects (the repair
        # lane answers the nothing-recoverable sentinel, never a wrong
        # accept).
        schema = {"minimum": 2**63}
        assert repair_json_loads(str(2**63), schema=schema) == 2**63
        assert repair_json_loads(str(2**63 - 1), schema=schema) == ""
        # i64::MIN and schema floats keep their exact / documented-lossy
        # contracts (the float spelling never refuses; a document above it
        # validates through).
        assert repair_json_loads(str(-(2**63)), schema={"minimum": -(2**63)}) == -(2**63)
        assert repair_json_loads(str(10**26), schema={"minimum": 1e25}) == 10**26

    def test_unconstrained_bigints_never_refuse(self) -> None:
        # Positions that constrain nothing pass, and the document's own
        # huge integers flow as before (the gate is schema-side only).
        assert repair_json_loads("5", schema={"default": _BIG}) == 5
        assert repair_json_loads("5", schema={"examples": [_BIG]}) == 5
        assert (
            repair_json_loads("5", schema={"description": f"values near {_BIG} exist"}) == 5
        )
        # A huge integer nested INSIDE the propertyNames subschema, at its
        # own unconstrained `default` position: not refused.
        assert repair_json_loads("5", schema={"propertyNames": {"default": _BIG}}) == 5
        assert repair_json_loads(str(_BIG + 5), schema={"type": "integer"}) == _BIG + 5

    def test_property_names_big_int_value_is_not_the_gates_refusal(self) -> None:
        # Edge case: a huge integer as the propertyNames value itself.
        # It is not a constrained position, so the gate stays silent — the
        # call may still fail later for a pre-existing reason (a scalar
        # subschema does not compile today; if that behavior changed to
        # acceptance, this test must NOT break — the assertion is only
        # about which refusal fires, so any error is caught and only the
        # gate's message is forbidden).
        try:
            repair_json_loads("5", schema={"propertyNames": _BIG})
        except ValueError as excinfo_value:
            assert "Schema constraint at" not in str(excinfo_value)

    def test_pointer_escapes_in_reached_keys(self) -> None:
        # A property key with pointer metacharacters escapes ~0/~1 in the
        # reported pointer (the same order resolve_chain unescapes).
        schema = {"properties": {"a/b": {"enum": [_BIG]}}}
        with pytest.raises(ValueError, match=r"Schema constraint at /properties/a~1b/enum/0\b"):
            repair_json_loads("5", schema=schema)


class TestLeapSecondPreservation:
    """RFC 3339 leap seconds (:60) must never be clamped backward to :59."""

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ('{"d":"2016-12-31T23:59:60Z"}', {"d": "2016-12-31T23:59:60Z"}),
            ('{"d":"2024-12-31T23:59:60+00:00"}', {"d": "2024-12-31T23:59:60Z"}),
            ('{"d":"2024-12-31T18:59:60-05:00"}', {"d": "2024-12-31T23:59:60Z"}),
            ('{"d":"2024-12-31T23:59:60.5Z"}', {"d": "2024-12-31T23:59:60.5Z"}),
            ('{"d":"2024-12-31T23:59:60-05:00"}', {"d": "2024-12-31T23:59:60-05:00"}),
            ('{"d":"2024-12-31 23:59:60"}', {"d": "2024-12-31T23:59:60"}),
            ('{"d":"2024-12-31T23:59:61Z"}', {"d": "2024-12-31T23:59:61Z"}),
        ],
    )
    def test_datetime_leap_seconds_never_clamp_to_59(
        self, raw: str, expected: dict[str, str]
    ) -> None:
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"d": {"type": "string", "format": "date-time"}},
        }
        assert repair_json_loads(raw, schema=schema) == expected

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ('{"t":"23:59:60"}', {"t": "23:59:60"}),
            ('{"t":"23:59:61"}', {"t": "23:59:61"}),
        ],
    )
    def test_time_leap_seconds_never_clamp_to_59(
        self, raw: str, expected: dict[str, str]
    ) -> None:
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"t": {"type": "string", "format": "time"}},
        }
        assert repair_json_loads(raw, schema=schema) == expected


class TestWideSchemaFuzzyKeyRemap:
    """Wide schemas (>64 properties) must not let an overflowing prefix bucket
    veto a clear typo winner or ignore 1-character keys."""

    @pytest.mark.parametrize("is_sibling_count", [16, 17, 30])
    def test_crowded_prefix_siblings_do_not_drop_clear_winner(
        self, is_sibling_count: int
    ) -> None:
        props: dict[str, Any] = {f"unrelated_{i:02d}": {"type": "integer"} for i in range(70)}
        for i in range(is_sibling_count - 1):
            props[f"is_flag_{i:02d}"] = {"type": "boolean"}
        props["is_active"] = {"type": "boolean"}
        schema: dict[str, Any] = {
            "type": "object",
            "properties": props,
            "additionalProperties": False,
        }
        assert repair_json_loads('{"is_actve": true}', schema=schema) == {"is_active": True}

    def test_short_key_typo_remaps_on_wide_schema(self) -> None:
        props: dict[str, Any] = {f"unrelated_{i:02d}": {"type": "integer"} for i in range(70)}
        props["ab"] = {"type": "string"}
        schema: dict[str, Any] = {
            "type": "object",
            "properties": props,
            "additionalProperties": False,
        }
        assert repair_json_loads('{"a": "ok"}', schema=schema) == {"ab": "ok"}


class TestNestedObjectSchemaRepair:
    """Key normalization and repair over nested objects carrying large subtrees."""

    def test_nested_objects_with_large_subtrees_preserve_values_on_valid_fast_path(self) -> None:
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {
                "label": {"type": "string"},
                "entries": {"type": "array", "items": {"type": "integer"}},
            },
        }
        expected: dict[str, Any] = {"label": "leaf", "entries": list(range(128))}
        for level in range(8):
            schema = {
                "type": "object",
                "properties": {"child": schema, "payload": {"type": "string"}},
            }
            expected = {"child": expected, "payload": f"level-{level}-" + "x" * 512}

        repaired, diags = repair_json_diagnostics(json.dumps(expected), schema=schema)
        assert repaired == expected
        assert diags == []

    def test_multi_level_fold_remaps_rename_nested_keys_and_record_diagnostics(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "first_name": {"type": "string"},
                "profile": {
                    "type": "object",
                    "properties": {
                        "display_name": {"type": "string"},
                        "history": {"type": "array", "items": {"type": "integer"}},
                    },
                },
                "data_blob": {"type": "array", "items": {"type": "integer"}},
            },
            "required": ["first_name", "profile"],
        }
        raw = json.dumps(
            {
                "First Name": "Ada",
                "Profile": {"Display-Name": "Ada L", "History": list(range(256))},
                "Data Blob": list(range(512)),
            }
        )
        expected = {
            "first_name": "Ada",
            "profile": {"display_name": "Ada L", "history": list(range(256))},
            "data_blob": list(range(512)),
        }

        repaired, diags = repair_json_diagnostics(raw, schema=schema)

        assert repaired == expected
        assert list(repaired) == ["first_name", "profile", "data_blob"]
        assert list(repaired["profile"]) == ["display_name", "history"]
        assert [(d["action"], d["path"], d["from"], d["to"]) for d in diags] == [
            ("remap_key", "$.First Name", "First Name", "first_name"),
            ("remap_key", "$.Profile", "Profile", "profile"),
            ("remap_key", "$.Data Blob", "Data Blob", "data_blob"),
            ("remap_key", "$.profile.Display-Name", "Display-Name", "display_name"),
            ("remap_key", "$.profile.History", "History", "history"),
        ]

    def test_multi_level_fuzzy_remaps_repair_nested_typos_and_record_diagnostics(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "account": {
                    "type": "object",
                    "properties": {
                        "display_name": {"type": "string"},
                        "contact": {
                            "type": "object",
                            "properties": {"email_address": {"type": "string"}},
                            "required": ["email_address"],
                            "additionalProperties": False,
                        },
                    },
                    "required": ["display_name", "contact"],
                    "additionalProperties": False,
                }
            },
            "required": ["account"],
            "additionalProperties": False,
        }
        raw = json.dumps(
            {"account": {"display_nam": "Ada", "contact": {"email_adress": "ada@example.com"}}}
        )
        expected = {
            "account": {"display_name": "Ada", "contact": {"email_address": "ada@example.com"}}
        }

        repaired, diags = repair_json_diagnostics(raw, schema=schema)

        assert repaired == expected
        assert list(repaired["account"]) == ["display_name", "contact"]
        assert [d for d in diags if d["action"] == "remap_key"] == [
            {
                "action": "remap_key",
                "path": "$.account.display_nam",
                "detail": "Remapped unknown key 'display_nam' to schema property 'display_name'",
                "from": "display_nam",
                "to": "display_name",
                "suggestion": None,
            },
            {
                "action": "remap_key",
                "path": "$.account.contact.email_adress",
                "detail": "Remapped unknown key 'email_adress' to schema property 'email_address'",
                "from": "email_adress",
                "to": "email_address",
                "suggestion": None,
            },
        ]

    @pytest.mark.parametrize(
        ("raw_input", "expected", "expected_remaps"),
        [
            (
                {"first-name": "Ada", "FIRST NAME": "Bob", "age": 30},
                {"first_name": "Ada", "FIRST NAME": "Bob", "age": 30},
                [("$.first-name", "first-name", "first_name")],
            ),
            (
                {"first-name": "Ada", "first_name": "Exact", "age": 30},
                {"first-name": "Ada", "first_name": "Exact", "age": 30},
                [],
            ),
            (
                {"first-name": ["Ada"], "age": 30},
                {"first-name": ["Ada"], "age": 30},
                [],
            ),
            (
                {"first-name": ["Ada"], "FIRST NAME": "Bob", "age": 30},
                {"first-name": ["Ada"], "first_name": "Bob", "age": 30},
                [("$.FIRST NAME", "FIRST NAME", "first_name")],
            ),
        ],
        ids=[
            "first-spelling-wins",
            "existing-target-blocks-rename",
            "incompatible-value-stays",
            "later-compatible-spelling-wins",
        ],
    )
    def test_colliding_slop_keys_keep_first_eligible_rename(
        self,
        raw_input: dict[str, Any],
        expected: dict[str, Any],
        expected_remaps: list[tuple[str, str, str]],
    ) -> None:
        schema = {
            "type": "object",
            "properties": {"first_name": {"type": "string"}, "age": {"type": "integer"}},
        }

        repaired, diags = repair_json_diagnostics(json.dumps(raw_input), schema=schema)

        assert repaired == expected
        assert list(repaired) == list(expected)
        assert [
            (d["path"], d["from"], d["to"])
            for d in diags
            if d["action"] == "remap_key"
        ] == expected_remaps

    def test_repair_path_colliding_remaps_keep_first_values_past_index_threshold(self) -> None:
        properties: dict[str, Any] = {
            "first_name": {"type": "string"},
            "count_7": {"type": "integer"},
            **{f"field_{i}": {"type": "integer"} for i in range(40)},
        }
        schema = {
            "type": "object",
            "properties": properties,
            "additionalProperties": True,
        }
        raw = json.dumps(
            {
                "first-name": "Ada",
                "FIRST NAME": "Bob",
                "Count-7": "7",
                "COUNT 7": 99,
                **{f"field_{i}": i for i in range(40)},
            }
        )

        repaired, diags = repair_json_diagnostics(raw, schema=schema, skip_json_loads=True)

        assert repaired == {
            "first_name": "Ada",
            "count_7": 7,
            **{f"field_{i}": i for i in range(40)},
            "FIRST NAME": "Bob",
            "COUNT 7": 99,
        }
        assert list(repaired) == [*properties, "FIRST NAME", "COUNT 7"]
        assert [(d["action"], d["path"]) for d in diags] == [
            ("remap_key", "$.first-name"),
            ("remap_key", "$.Count-7"),
            ("coerce", "$.count_7"),
        ]

    def test_incompatible_nested_fold_keeps_original_key_and_value(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "need": {"type": "integer"},
                "child": {
                    "type": "object",
                    "properties": {"a": {"type": "integer"}, "b": {"type": "integer"}},
                    "required": ["a", "b"],
                    "additionalProperties": False,
                },
            },
            "required": ["need"],
            "additionalProperties": True,
        }
        raw = json.dumps({"need": "5", "Child": {"a": "1"}})

        repaired, diags = repair_json_diagnostics(raw, schema=schema)

        assert repaired == {"need": 5, "Child": {"a": "1"}}
        assert list(repaired) == ["need", "Child"]
        assert [(d["action"], d["path"]) for d in diags] == [
            ("suggest", "$.Child"),
            ("coerce", "$.need"),
        ]

    def test_pattern_properties_and_additional_drops_preserve_order_and_diagnostics(self) -> None:
        schema = {
            "type": "object",
            "properties": {"zeta": {"type": "integer"}, "alpha": {"type": "string"}},
            "patternProperties": {"^num_": {"type": "integer"}},
            "additionalProperties": False,
        }
        raw = json.dumps(
            {"alpha": "a", "num_b": "2", "unknown": "x", "zeta": "1", "num_a": "3"}
        )

        repaired, diags = repair_json_diagnostics(raw, schema=schema)

        assert repaired == {"zeta": 1, "alpha": "a", "num_b": 2, "num_a": 3}
        assert list(repaired) == ["zeta", "alpha", "num_b", "num_a"]
        assert [(d["action"], d["path"]) for d in diags] == [
            ("coerce", "$.zeta"),
            ("coerce", "$.num_b"),
            ("drop_property", "$.unknown"),
            ("coerce", "$.num_a"),
        ]

    def test_unsupported_pattern_regex_suggests_and_drops_with_full_diagnostics(self) -> None:
        schema = {
            "type": "object",
            "properties": {"n": {"type": "integer"}},
            "patternProperties": {"^a.c$": {"type": "string"}},
            "additionalProperties": False,
        }
        raw = json.dumps({"abc": "x", "n": "7"})

        repaired, diags = repair_json_diagnostics(raw, schema=schema)

        assert repaired == {"n": 7}
        assert diags == [
            {
                "action": "suggest",
                "path": "$.abc",
                "detail": "Skipped unsupported patternProperties regex '^a.c$'",
                "from": None,
                "to": None,
                "suggestion": None,
            },
            {
                "action": "coerce",
                "path": "$.n",
                "detail": "Coerced string to integer",
                "from": "7",
                "to": 7,
                "suggestion": None,
            },
            {
                "action": "drop_property",
                "path": "$.abc",
                "detail": "Dropped extra property not covered by schema",
                "from": "x",
                "to": None,
                "suggestion": None,
            },
        ]

    def test_additional_properties_schema_repairs_keep_input_order_and_diagnostics(self) -> None:
        schema = {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "additionalProperties": {
                "type": "object",
                "properties": {"id": {"type": "integer"}, "label": {"type": "string"}},
                "required": ["id"],
            },
        }
        raw = json.dumps(
            {
                "x1": {"id": "1", "label": "l" * 256},
                "name": "Ada",
                "x2": {"id": "2", "label": "two"},
            }
        )

        repaired, diags = repair_json_diagnostics(raw, schema=schema)

        assert repaired == {
            "name": "Ada",
            "x1": {"id": 1, "label": "l" * 256},
            "x2": {"id": 2, "label": "two"},
        }
        assert list(repaired) == ["name", "x1", "x2"]
        assert [(d["action"], d["path"]) for d in diags] == [
            ("coerce", "$.x1.id"),
            ("coerce", "$.x2.id"),
        ]

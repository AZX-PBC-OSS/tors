"""Tors-native end-to-end suite for the pydantic round-trip and assembled pipeline.

Provenance: this file is tors-native (no upstream twin). It proves the
real-world agent pattern end to end: a pydantic v2 model goes straight into
``schema=`` (the runtime calls ``Model.model_json_schema()`` itself),
damaged LLM output is repaired against it, and the result round-trips
through ``Model.model_validate``. It also pins the assembled composition
behind those entry points: the CommonMark fence pre-pass feeding the batch
repair parser and schema alignment, the ``deadline_ms`` budget bounding the
composed call, and streaming/batch agreement on the same payloads. Upstream
``json_repair`` 0.63.4 by Stefano Baccianella (MIT,
https://github.com/mangiucugna/json_repair) is context only: its ``schema=``
accepts pydantic v2 models too, but the agent round-trip pattern is
tors-native scope (tors additionally injects field defaults/default-factories
into the generated schema and skips the phantom alias-name entries upstream
creates: see design §9). Contract: design-json-repair-port.md §§4, 6, 8.
"""

from __future__ import annotations

import enum
import json
from typing import Any, Literal

import pytest

from tors import JsonRepairer, repair_json, repair_json_diagnostics, repair_json_loads

pydantic = pytest.importorskip("pydantic")


class ProductReview(pydantic.BaseModel):
    """Typical single-object agent payload: rating coerces, rest default.

    `extra="forbid"` is the strict-agent convention (the generated schema
    carries `additionalProperties: false`) and is what makes the key-repair
    ladder remap unknown spellings instead of keeping them as extras.
    """

    model_config = pydantic.ConfigDict(extra="forbid")

    name: str
    rating: int = pydantic.Field(ge=1, le=5)
    tags: list[str] = pydantic.Field(default_factory=list)
    verified: bool = False
    review_title: str = ""


class LineItem(pydantic.BaseModel):
    """One nested row of the order payload."""

    sku: str
    qty: int
    price: float


class Order(pydantic.BaseModel):
    """Typical nested agent payload: a list of models plus a total."""

    order_id: str
    items: list[LineItem]
    total: float


class ColorPick(pydantic.BaseModel):
    """Single-Literal model, for the enum-suggestion path."""

    color: Literal["red", "green", "blue"]


class SimpleNote(pydantic.BaseModel):
    """One bare required str: no safe salvage fill exists for it."""

    note: str


class MetricRecord(pydantic.BaseModel):
    """One metric row of the combined nested report model."""

    model_config = pydantic.ConfigDict(extra="forbid")

    display_name: str
    amount: int | str
    raw_code: str = ""
    labels: list[str] = pydantic.Field(default_factory=list)


class ReportGroup(pydantic.BaseModel):
    """One group of metric rows in the combined nested report model."""

    model_config = pydantic.ConfigDict(extra="forbid")

    group_name: str
    metrics: list[MetricRecord]


class CombinedReport(pydantic.BaseModel):
    """Nested model combining $defs, union fields, and defaults."""

    model_config = pydantic.ConfigDict(extra="forbid")

    report_id: str
    groups: list[ReportGroup]
    reviewer: str = "auto"


_PUNCTUATION_RUN = "1" + "-1" * 24 + "-1"

_ESCAPE_AND_EMPTY_STREAM_SHAPES: tuple[tuple[str, str], ...] = (
    (
        r'{"items": [[], [], []], "note": "line\nquote \"x\" \u0041 \f \/", '
        r'"tail": [[], []]}',
        r'{"items": [[], [], []], "note": "line\nquote \"x\" A \f /", '
        r'"tail": [[], []]}',
    ),
    (
        r'[[] , [], {"k": "a\fb\/c"}, [], [], "tail"]',
        r'[[], [], {"k": "a\fb/c"}, [], [], "tail"]',
    ),
    (
        r'[[] , [] , {"note": "a\fb\/c\u0041',
        r'[{"note": "a\\fb\\/cA"}]',
    ),
)


_DIAGNOSTIC_ACTIONS: frozenset[str] = frozenset(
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


class TestModelAsSchema:
    def test_model_accepted_directly(self) -> None:
        # Pattern: the model class goes straight into schema=, no manual call.
        value = repair_json_loads('{"name": "x", "rating": "4"}', schema=ProductReview)
        assert value == {
            "name": "x",
            "rating": 4,
            "tags": [],
            "verified": False,
            "review_title": "",
        }
        model = ProductReview.model_validate(value)
        assert model.rating == 4
        assert isinstance(model.rating, int)

    def test_fenced_model_output(self) -> None:
        # Pattern: prose + one fence still repairs against the model.
        raw = 'Here is your review:\n```json\n{"name": "x", "rating": "4",}\n```\nHope this helps!'
        value = repair_json_loads(raw, schema=ProductReview)
        model = ProductReview.model_validate(value)
        assert model.name == "x"
        assert model.rating == 4

    def test_unfenced_prose_output(self) -> None:
        # Pattern: prose prefix + truncated JSON is completed and coerced.
        raw = 'Sure! {"name": "x", "rating": 5, "tags": ["a", "b"]'
        value = repair_json_loads(raw, schema=ProductReview)
        model = ProductReview.model_validate(value)
        assert model.rating == 5
        assert model.tags == ["a", "b"]
        assert model.verified is False


class TestKeyRepair:
    def test_key_typos_fixed_then_validated(self) -> None:
        # Pattern: case typos remap first, then the model validates.
        value = repair_json_loads('{"Name": "x", "Rating": "3"}', schema=ProductReview)
        assert value["name"] == "x"
        assert value["rating"] == 3
        ProductReview.model_validate(value)
        # Pattern: the kebab variant folds onto the snake_case field.
        kebab = repair_json_loads(
            '{"name": "x", "rating": 4, "review-title": "T"}',
            schema=ProductReview,
        )
        assert kebab["review_title"] == "T"
        ProductReview.model_validate(kebab)


class TestNestedPayloads:
    def test_nested_order(self) -> None:
        # Pattern: deep scalars coerce inside nested models, fenced or not.
        bare = '{order_id: "A-1", items: [{sku: "w-1", qty: "2", price: 3.5},], total: "19.99",}'
        fenced = "```json\n" + bare + "\n```"
        for raw in (bare, fenced):
            value = repair_json_loads(raw, schema=Order)
            assert value == {
                "order_id": "A-1",
                "items": [{"sku": "w-1", "qty": 2, "price": 3.5}],
                "total": 19.99,
            }
            order = Order.model_validate(value)
            assert order.total == 19.99
            assert isinstance(order.total, float)
            assert isinstance(order.items[0], LineItem)
            assert order.items[0].qty == 2
            assert isinstance(order.items[0].qty, int)


class TestSchemaErrors:
    def test_enum_suggestion_e2e(self) -> None:
        # Pattern: a near-miss Literal value errors with a "Did you mean".
        with pytest.raises(ValueError, match="Did you mean"):
            repair_json_loads('{"color": "blu"}', schema=ColorPick)

    def test_missing_required_reported(self) -> None:
        # Pattern: a bare required str cannot be filled, even via salvage.
        with pytest.raises(ValueError, match="Missing required properties"):
            repair_json_loads("{}", schema=SimpleNote)
        with pytest.raises(ValueError, match="Missing required properties"):
            repair_json_loads("{}", schema=SimpleNote, salvage=True)


class TestObservability:
    def test_diagnostics_tell_the_story(self) -> None:
        # Pattern: diagnostics narrate the same repair that loads returns.
        raw = 'Here is your review:\n```json\n{"name": "x", "rating": "4",}\n```\nHope this helps!'
        value, diags = repair_json_diagnostics(raw, schema=ProductReview)
        assert value == repair_json_loads(raw, schema=ProductReview)
        assert any(d["action"] == "coerce" for d in diags)
        assert all(d["action"] in _DIAGNOSTIC_ACTIONS for d in diags)

    def test_str_spelling_roundtrip(self) -> None:
        # Pattern: the str spelling serializes exactly the loads value.
        raw = 'Here is your review:\n```json\n{"name": "x", "rating": "4",}\n```\nHope this helps!'
        text = repair_json(raw, schema=ProductReview)
        assert json.loads(text) == repair_json_loads(raw, schema=ProductReview)


# Positive and finite but rounds to Duration::ZERO at the native boundary, so
# deadline checks fire deterministically on the first check: no wall-clock race.
_EXPIRED_DEADLINE_MS = 1e-9
# Far larger than any repair this suite drives, so the budget is a no-op.
_GENEROUS_DEADLINE_MS = 1e9


class TestFencedPipelineAssembly:
    """The assembled batch pipeline through the real entry points: the
    CommonMark fence pre-pass unwraps one wrapping fence, and the batch
    repair parser repairs and schema-aligns the payload. Every fence
    spelling of the same damaged payload must land where the non-fenced
    payload lands, and the deadline must bound the composed call.
    """

    # Bare keys, trailing commas, and string-typed numbers: the repair
    # parse and the schema alignment both have to run for this to land on
    # _WANT, and the fence unwrap has to hand them the payload intact.
    _DAMAGED = '{order_id: "A-1", items: [{sku: "w-1", qty: "2", price: 3.5},], total: "19.99",}'
    _WANT = {
        "order_id": "A-1",
        "items": [{"sku": "w-1", "qty": 2, "price": 3.5}],
        "total": 19.99,
    }

    _FENCE_SHAPES = {
        "fence-json": ("```json", "```"),
        "fence-untagged": ("```", "```"),
        "fence-tilde": ("~~~json", "~~~"),
        "fence-indented": ("  ```json", "  ```"),
    }

    def test_non_fenced_baseline_repairs_against_the_model(self) -> None:
        value = repair_json_loads(self._DAMAGED, schema=Order)
        assert value == self._WANT
        assert Order.model_validate(value).total == 19.99

    @pytest.mark.parametrize("shape", sorted(_FENCE_SHAPES))
    def test_fenced_malformed_payload_lands_on_the_baseline(self, shape: str) -> None:
        opener, closer = self._FENCE_SHAPES[shape]
        value = repair_json_loads(f"{opener}\n{self._DAMAGED}\n{closer}", schema=Order)
        assert value == self._WANT
        Order.model_validate(value)

    @pytest.mark.parametrize("terminator", ["\n", ""], ids=["newline", "no-final-newline"])
    def test_crlf_fenced_payload_repairs_with_or_without_a_final_newline(
        self, terminator: str
    ) -> None:
        raw = f"```json\r\n{self._DAMAGED}\r\n```{terminator}"
        assert repair_json_loads(raw, schema=Order) == self._WANT

    def test_diagnostics_agree_across_the_fence_boundary(self) -> None:
        fenced = f"```json\n{self._DAMAGED}\n```"
        value, diags = repair_json_diagnostics(fenced, schema=Order)
        assert value == self._WANT
        assert diags == repair_json_diagnostics(self._DAMAGED, schema=Order)[1]
        assert any(d["action"] == "coerce" for d in diags)

    def test_expired_deadline_bounds_the_fenced_pipeline(self) -> None:
        fenced = f"```json\n{self._DAMAGED}\n```"
        for call in (repair_json, repair_json_loads, repair_json_diagnostics):
            with pytest.raises(TimeoutError, match="deadline exceeded"):
                call(fenced, schema=Order, deadline_ms=_EXPIRED_DEADLINE_MS)

    def test_generous_deadline_preserves_the_unbounded_answer(self) -> None:
        fenced = f"```json\n{self._DAMAGED}\n```"
        assert (
            repair_json_loads(fenced, schema=Order, deadline_ms=_GENEROUS_DEADLINE_MS) == self._WANT
        )


class TestStreamingBatchParity:
    """The streaming surface (``JsonRepairer``) finalizes to the batch
    engine's answer on the same damaged payloads the batch pipeline
    repairs: the cross-slice consistency every token-stream consumer
    depends on. The fence pre-pass is batch-side only (a documented
    streaming divergence), so a fenced shape reaches the stream through
    its garbage-skip instead: the single-fence container payloads below
    land on the same text either way, and are pinned here. The stream's
    divergence classes keep their documented shapes inside a fence too
    (a fenced top-level scalar recovers to ``"hi"`` in the engine and to
    the empty sentinel in the stream), so they are deliberately not
    asserted.
    """

    @pytest.mark.parametrize(
        "raw",
        [
            '{order_id: "A-1", items: [], total: "19.99",}',
            '```json\n{order_id: "A-1", items: [], total: "19.99",}\n```',
            '~~~json\n{order_id: "A-1", items: [], total: "19.99",}\n~~~',
            '```json\n{order_id: "A-1", items: [1, 2,, "trunc"',
            'Here:\n```json\n{"name": "x", "rating": "4",}\n```\nHope this helps!',
        ],
        ids=["bare", "fenced", "tilde-fenced", "fenced-truncated", "prose-fenced"],
    )
    def test_stream_end_matches_batch_repair(self, raw: str) -> None:
        repairer = JsonRepairer()
        repairer.push(raw)
        assert repairer.end() == repair_json(raw)

    def test_prose_fenced_parity_survives_every_chunk_boundary(self) -> None:
        # A fence opener split across pushes can otherwise leave its info
        # string in a provisional top-level token and change garbage-skip.
        raw = 'Here:\n```json\n{"name": "x", "rating": "4",}\n```\nHope this helps!'
        want = repair_json(raw)
        for split in range(len(raw) + 1):
            repairer = JsonRepairer()
            repairer.push(raw[:split])
            repairer.push(raw[split:])
            assert repairer.end() == want, f"split at {split}"

    @pytest.mark.parametrize(
        ("raw", "expected"),
        _ESCAPE_AND_EMPTY_STREAM_SHAPES,
        ids=["escape-heavy-valid", "empty-array-soup-valid", "cut-empty-array-escape"],
    )
    def test_empty_array_and_escape_heavy_inputs_match_batch_exactly(
        self, raw: str, expected: str
    ) -> None:
        # Exact output first, then every chunk boundary: escape marks and
        # deferred empty-array marks must finalize to the batch engine's text.
        assert repair_json(raw) == expected
        whole = JsonRepairer()
        whole.push(raw)
        assert whole.snapshot() == expected
        assert whole.end() == expected
        char_by_char = JsonRepairer()
        for ch in raw:
            char_by_char.push(ch)
        assert char_by_char.end() == expected
        for split in range(1, len(raw)):
            repairer = JsonRepairer()
            repairer.push(raw[:split])
            repairer.push(raw[split:])
            assert repairer.end() == expected, f"split at {split}"
        reused = JsonRepairer()
        reused.push(raw)
        assert reused.end() == expected
        reused.reset()
        reused.push(raw)
        assert reused.end() == expected


class TestAssembledSchemaPipeline:
    """Combined JSON schema and repair workload through the public batch API.

    The 2020-12 schema keeps every layer in one document: root and subschema
    validation through ``$defs`` (array items plus ``$ref`` tag strings), a
    ``["string", "integer"]`` type union whose string branch carries
    ``maxLength``, nested object key normalization and repair, a
    punctuation-dense number run, and malformed parser input. Each test
    asserts exact deterministic output and checks ``repair_json``,
    ``repair_json_loads``, and ``repair_json_diagnostics`` parity.
    """

    _DRAFT_07 = "http://json-schema.org/draft-07/schema#"
    _DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

    _SCHEMA_2020_12 = {
        "$schema": _DRAFT_2020_12,
        "$defs": {
            "tag": {"type": "string"},
            "metric": {
                "type": "object",
                "properties": {
                    "display_name": {"type": "string"},
                    "amount": {"type": ["string", "integer"], "maxLength": 1},
                    "raw_code": {"type": "string"},
                    "labels": {
                        "type": "array",
                        "items": {"$ref": "#/$defs/tag"},
                    },
                },
                "required": ["display_name", "amount"],
                "additionalProperties": False,
            },
            "group": {
                "type": "object",
                "properties": {
                    "group_name": {"type": "string"},
                    "metrics": {
                        "type": "array",
                        "items": {"$ref": "#/$defs/metric"},
                    },
                },
                "required": ["group_name", "metrics"],
                "additionalProperties": False,
            },
        },
        "type": "object",
        "properties": {
            "report_id": {"type": "string"},
            "groups": {
                "type": "array",
                "items": {"$ref": "#/$defs/group"},
            },
        },
        "required": ["report_id", "groups"],
        "additionalProperties": False,
    }

    _SCHEMA_DRAFT_07 = {
        "$schema": _DRAFT_07,
        "$defs": {
            "entry": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "reading": {"type": "integer"},
                },
                "required": ["name", "reading"],
                "additionalProperties": False,
            },
        },
        "type": "object",
        "properties": {
            "entries": {
                "type": "array",
                "items": {"$ref": "#/$defs/entry"},
            },
            "tuple": {
                "type": "array",
                "items": [{"type": "string"}, {"type": "integer"}],
                "additionalItems": False,
            },
            "reviewer": {"type": "string"},
            "credit_card": {"type": "integer"},
            "billing_address": {"type": "string"},
        },
        "required": ["entries", "reviewer"],
        "dependencies": {"credit_card": ["billing_address"]},
        "additionalProperties": False,
    }

    _FAST_RAW = json.dumps(
        {
            "Report-Id": "R-1",
            "Groups": [
                {
                    "Group-Name": "alpha",
                    "Metrics": [
                        {
                            "Display-Name": "first",
                            "amount": "42",
                            "Raw-Code": "1-1-1-1",
                            "Labels": [1, "two"],
                        },
                        {"Display-Name": "second", "amount": 42, "Labels": ["x"]},
                    ],
                }
            ],
        }
    )

    _FAST_EXPECTED = {
        "report_id": "R-1",
        "groups": [
            {
                "group_name": "alpha",
                "metrics": [
                    {
                        "display_name": "first",
                        "amount": 42,
                        "raw_code": "1-1-1-1",
                        "labels": ["1", "two"],
                    },
                    {"display_name": "second", "amount": 42, "labels": ["x"]},
                ],
            }
        ],
    }

    @staticmethod
    def _malformed_raw() -> str:
        return (
            "{\n"
            '  report_id: "R-2",\n'
            '  "groups": [\n'
            "    {\n"
            '      group_name: "beta",\n'
            "      metrics: [\n"
            '        {display_name: "first", amount: "42", raw_code: '
            + _PUNCTUATION_RUN
            + ', labels: [1, "two"],},\n'
            '        {display_name: "second", amount: 42, labels: ["x"]},\n'
            "      ],\n"
            "    },\n"
            "  ],\n"
            "}"
        )

    @staticmethod
    def _malformed_expected() -> dict[str, Any]:
        return {
            "report_id": "R-2",
            "groups": [
                {
                    "group_name": "beta",
                    "metrics": [
                        {
                            "display_name": "first",
                            "amount": 42,
                            "raw_code": _PUNCTUATION_RUN,
                            "labels": ["1", "two"],
                        },
                        {"display_name": "second", "amount": 42, "labels": ["x"]},
                    ],
                }
            ],
        }

    _DRAFT_07_RAW = '''{
  entries: [{name: "alpha", reading: "1",}, {name: "beta", reading: 2}],
  tuple: ["x", "2", true],
  reviewer: "Ada",
  credit_card: 4111111111111111,
  billing_address: "1 Main St",
}'''

    _DRAFT_07_EXPECTED = {
        "entries": [
            {"name": "alpha", "reading": 1},
            {"name": "beta", "reading": 2},
        ],
        "tuple": ["x", 2],
        "reviewer": "Ada",
        "credit_card": 4111111111111111,
        "billing_address": "1 Main St",
    }

    _SALVAGE_RAW = '''noise {"unrelated": 1}
{"report_id": "R-1", "groups": [
  {"group_name": "alpha", "metrics": [
     {"display_name": "bad", "amount": "N/A"},
     {"display_name": "ok", "amount": "42"}
  ]},
  {"group_name": "beta"}
]}'''

    _SALVAGE_EXPECTED = {
        "report_id": "R-1",
        "groups": [
            {"group_name": "alpha", "metrics": [{"display_name": "ok", "amount": 42}]},
            {"group_name": "beta", "metrics": []},
        ],
    }

    def test_fast_path_workload_parity_across_batch_entry_points(self) -> None:
        raw = self._FAST_RAW
        expected = self._FAST_EXPECTED
        loaded = repair_json_loads(raw, schema=self._SCHEMA_2020_12)
        text = repair_json(raw, schema=self._SCHEMA_2020_12)
        value, diagnostics = repair_json_diagnostics(raw, schema=self._SCHEMA_2020_12)

        assert loaded == expected
        assert value == expected
        assert json.loads(text) == expected
        assert text == json.dumps(expected)
        assert repair_json_diagnostics(raw, schema=self._SCHEMA_2020_12) == (value, diagnostics)
        assert {d["action"] for d in diagnostics} <= _DIAGNOSTIC_ACTIONS
        assert (
            "coerce",
            "$.groups[0].metrics[0].labels[0]",
        ) in {(d["action"], d["path"]) for d in diagnostics}
        assert (
            "remap_key",
            "$.groups[0].metrics[0].Raw-Code",
        ) in {(d["action"], d["path"]) for d in diagnostics}

    def test_malformed_parser_workload_parity_across_batch_entry_points(self) -> None:
        raw = self._malformed_raw()
        expected = self._malformed_expected()

        for skip in (False, True):
            assert repair_json_loads(raw, schema=self._SCHEMA_2020_12, skip_json_loads=skip) == (
                expected
            )
            assert repair_json(raw, schema=self._SCHEMA_2020_12, skip_json_loads=skip) == (
                json.dumps(expected)
            )
        value, diagnostics = repair_json_diagnostics(raw, schema=self._SCHEMA_2020_12)
        assert value == expected
        # Type-union branches are speculative, so the winning amount
        # branch's coercion is rolled back with the candidate's records.
        assert [(d["action"], d["path"]) for d in diagnostics] == [
            ("coerce", "$.groups[0].metrics[0].labels[0]"),
        ]

    def test_draft07_defs_workload_parity_across_batch_entry_points(self) -> None:
        raw = self._DRAFT_07_RAW
        expected = self._DRAFT_07_EXPECTED
        loaded = repair_json_loads(raw, schema=self._SCHEMA_DRAFT_07)
        text = repair_json(raw, schema=self._SCHEMA_DRAFT_07)
        value, diagnostics = repair_json_diagnostics(raw, schema=self._SCHEMA_DRAFT_07)

        assert loaded == expected
        assert value == expected
        assert json.loads(text) == expected
        assert text == json.dumps(expected)
        assert [(d["action"], d["path"]) for d in diagnostics] == [
            ("coerce", "$.entries[0].reading"),
            ("coerce", "$.tuple[1]"),
            ("drop_item", "$.tuple[2]"),
        ]
        with pytest.raises(ValueError, match="billing_address"):
            repair_json_loads(
                '{"entries": [], "reviewer": "Ada", "credit_card": 1}',
                schema=self._SCHEMA_DRAFT_07,
            )

    def test_salvage_combined_workload_skips_fragments_and_drops_invalid_items(self) -> None:
        raw = self._SALVAGE_RAW
        expected = self._SALVAGE_EXPECTED

        for skip in (False, True):
            assert repair_json_loads(
                raw, schema=self._SCHEMA_2020_12, salvage=True, skip_json_loads=skip
            ) == expected
        value, diagnostics = repair_json_diagnostics(
            raw, schema=self._SCHEMA_2020_12, salvage=True, skip_json_loads=True
        )
        text = repair_json(
            raw, schema=self._SCHEMA_2020_12, salvage=True, skip_json_loads=True
        )
        assert value == expected
        assert text == json.dumps(expected)
        assert json.loads(text) == expected
        actions = [(d["action"], d["path"]) for d in diagnostics]
        assert ("skip_fragment", "$") in actions
        assert ("drop_item", "$.groups[0].metrics[0]") in actions
        assert ("fill_required", "$.groups[1].metrics") in actions
        with pytest.raises(ValueError):
            repair_json_loads(
                raw, schema=self._SCHEMA_2020_12, salvage=False, skip_json_loads=True
            )

    def test_wide_object_schema_on_malformed_input_parity(self) -> None:
        properties: dict[str, Any] = {
            f"field_{i}": {"type": "integer"} for i in range(96)
        }
        properties["display_name"] = {"type": "string"}
        schema = {
            "type": "object",
            "properties": properties,
            "additionalProperties": False,
        }
        raw = '''{
  field_0: "0",
  field_63: "63",
  display_name: "Ada",
  field_95: "95",
  extra: 1,
}'''
        expected = {"field_0": 0, "field_63": 63, "field_95": 95, "display_name": "Ada"}

        for skip in (False, True):
            assert repair_json_loads(raw, schema=schema, skip_json_loads=skip) == expected
        value, diagnostics = repair_json_diagnostics(raw, schema=schema)
        text = repair_json(raw, schema=schema)
        assert value == expected
        assert json.loads(text) == expected
        assert text == json.dumps(expected)
        assert [(d["action"], d["path"]) for d in diagnostics] == [
            ("coerce", "$.field_0"),
            ("coerce", "$.field_63"),
            ("coerce", "$.field_95"),
            ("drop_property", "$.extra"),
        ]

    def test_deadline_bounds_the_combined_workload(self) -> None:
        raw = self._malformed_raw()
        expected = self._malformed_expected()

        for call in (repair_json, repair_json_loads, repair_json_diagnostics):
            with pytest.raises(TimeoutError, match="deadline exceeded"):
                call(raw, schema=self._SCHEMA_2020_12, deadline_ms=_EXPIRED_DEADLINE_MS)
            result = call(
                raw, schema=self._SCHEMA_2020_12, deadline_ms=_GENEROUS_DEADLINE_MS
            )
            if call is repair_json_diagnostics:
                assert result[0] == expected
            elif call is repair_json:
                assert json.loads(result) == expected
            else:
                assert result == expected


class TestCombinedModelRoundTrip:
    """Pydantic round-trips over the combined nested workload."""

    def test_renamed_nested_model_payload_round_trips(self) -> None:
        raw = json.dumps(
            {
                "Report-Id": "R-1",
                "Groups": [
                    {
                        "Group-Name": "alpha",
                        "Metrics": [
                            {
                                "Display-Name": "first",
                                "amount": "42",
                                "Raw-Code": "1-1-1-1",
                                "Labels": [1, "two"],
                            },
                            {"Display-Name": "second", "amount": 42},
                        ],
                    }
                ],
                "Reviewer": "Ada",
                "Unused": True,
            }
        )
        expected = {
            "report_id": "R-1",
            "groups": [
                {
                    "group_name": "alpha",
                    "metrics": [
                        {
                            "display_name": "first",
                            "amount": 42,
                            "raw_code": "1-1-1-1",
                            "labels": ["1", "two"],
                        },
                        {
                            "display_name": "second",
                            "amount": 42,
                            "raw_code": "",
                        },
                    ],
                }
            ],
            "reviewer": "Ada",
        }

        value = repair_json_loads(raw, schema=CombinedReport)
        value_from_diagnostics, diagnostics = repair_json_diagnostics(
            raw, schema=CombinedReport
        )
        text = repair_json(raw, schema=CombinedReport)

        assert value == expected
        assert value_from_diagnostics == expected
        assert json.loads(text) == expected
        assert text == json.dumps(expected)
        assert diagnostics
        model = CombinedReport.model_validate(value)
        assert model.report_id == "R-1"
        assert model.reviewer == "Ada"
        first, second = model.groups[0].metrics
        assert first.display_name == "first"
        assert first.amount == 42
        assert isinstance(first.amount, int)
        assert first.raw_code == "1-1-1-1"
        assert first.labels == ["1", "two"]
        assert second.raw_code == ""
        assert second.labels == []

    def test_malformed_model_payload_with_number_run_round_trips(self) -> None:
        raw = (
            '{report_id: "R-2", groups: [{group_name: "beta", metrics: ['
            '{display_name: "first", amount: "42", raw_code: '
            + _PUNCTUATION_RUN
            + ', labels: [1, "two"],},'
            '{display_name: "second", amount: 42, labels: ["x"]},'
            "]}]}"
        )
        expected = {
            "report_id": "R-2",
            "groups": [
                {
                    "group_name": "beta",
                    "metrics": [
                        {
                            "display_name": "first",
                            "amount": 42,
                            "raw_code": _PUNCTUATION_RUN,
                            "labels": ["1", "two"],
                        },
                        {
                            "display_name": "second",
                            "amount": 42,
                            "raw_code": "",
                            "labels": ["x"],
                        },
                    ],
                }
            ],
            "reviewer": "auto",
        }

        value = repair_json_loads(raw, schema=CombinedReport)
        assert value == expected
        model = CombinedReport.model_validate(value)
        first, second = model.groups[0].metrics
        assert model.reviewer == "auto"
        assert first.raw_code == _PUNCTUATION_RUN
        assert first.amount == 42
        assert isinstance(first.amount, int)
        assert first.labels == ["1", "two"]
        assert second.labels == ["x"]


class TestModelEdgeCases:
    """Pydantic model edges at the schema boundary."""

    def test_v1_style_model_is_rejected_gracefully(self) -> None:
        class V1Style:
            """Duck-typed: has .schema() (the v1 spelling), no v2 machinery."""

            @classmethod
            def schema(cls) -> dict[str, Any]:  # pragma: no cover - never called
                return {"type": "object"}

        with pytest.raises(ValueError, match="pydantic v2 model"):
            repair_json_loads('{"a": 1}', schema=V1Style)  # type: ignore[arg-type]

    def test_aliased_field_default_pins_the_tors_divergence(self) -> None:
        # Upstream's schema_from_input creates a phantom entry for the
        # field name next to the alias; tors injects the default under the
        # alias only (the name validators actually accept): design §9.
        class Aliased(pydantic.BaseModel):
            name: str = pydantic.Field(default="x", alias="userName")

        assert repair_json_loads("{", schema=Aliased, skip_json_loads=True) == {"userName": "x"}

    def test_enum_member_default_uses_the_member_value(self) -> None:
        class Color(enum.Enum):
            RED = "red"

        class Pick(pydantic.BaseModel):
            c: Color = Color.RED

        # The Enum-member default is injected as its member value (the
        # JSON spelling), not the member's repr.
        assert repair_json_loads("{", schema=Pick, skip_json_loads=True) == {"c": "red"}

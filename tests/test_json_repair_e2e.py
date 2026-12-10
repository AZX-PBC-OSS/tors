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

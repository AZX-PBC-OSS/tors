"""Shared serializer-container fixtures for the log-scrubbing tests.

Used by both ``tests/test_scrub_log_text_handoffs.py`` (unit shapes) and
``tests/test_scrub_log_text_parity.py`` (independent contract sweeps) so the
wrapped JSON / repr spellings and their sibling assertions cannot drift.
"""

from __future__ import annotations

import ast
import json


def serialize_container(value: str, shape: str, key: str = "hdr") -> str:
    if shape == "raw":
        return json.dumps({key: value, "next": "safe"})
    if shape == "repr":
        return repr({"payload": json.dumps({key: value, "next": "safe"})})
    if shape == "repr_solo":
        return repr(json.dumps({key: value, "next": "safe"}))
    if shape == "nested":
        return json.dumps({"payload": json.dumps({key: value, "next": "safe"})})
    return json.dumps([{key: value}, {"next": "safe"}])


def assert_serializer_sibling(
    masked: str,
    shape: str,
    key: str = "hdr",
    *,
    require_mask: bool = True,
) -> None:
    if shape == "raw":
        parsed = json.loads(masked)
        assert parsed["next"] == "safe"
        assert not require_mask or "***" in parsed[key]
    elif shape == "raw_array":
        parsed = json.loads(masked)
        assert parsed[1]["next"] == "safe"
        assert not require_mask or "***" in parsed[0][key]
    elif shape == "repr":
        outer = ast.literal_eval(masked)
        assert isinstance(outer, dict)
        inner = json.loads(outer["payload"])
        assert inner["next"] == "safe"
        assert not require_mask or "***" in inner[key]
    elif shape == "nested":
        outer = json.loads(masked)
        inner = json.loads(outer["payload"])
        assert inner["next"] == "safe"
        assert not require_mask or "***" in inner[key]
    else:
        inner = json.loads(ast.literal_eval(masked))
        assert inner["next"] == "safe"
        assert not require_mask or "***" in inner[key]

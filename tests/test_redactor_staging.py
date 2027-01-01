"""Staging: four ordered stages, each scanning the previous stage's output.

Pinned by observable output: a four-stage replacement chain that only
converges if every stage sees the previous stage's output, and the
compile-time refusal of a stage outside the supported range.
"""

from __future__ import annotations

import pytest

import tors

# --- staging ---------------------------------------------------------------


def test_four_stages_run_in_order_and_each_sees_the_previous_output() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "first",
                "prefixes": ["aaa"],
                "min_tail": 1,
                "tail_charset": {"chars": "xyz"},
                "left_boundary": "none",
                "replace": tors.Replace.literal("<one>"),
                "stage": 0,
            },
            {
                "kind": "segment",
                "name": "second",
                "segments": [{"kind": "literal", "value": "<one>"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.literal("<two>"),
                "stage": 1,
            },
            {
                "kind": "segment",
                "name": "third",
                "segments": [{"kind": "literal", "value": "<two>"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.literal("<three>"),
                "stage": 2,
            },
            {
                "kind": "segment",
                "name": "fourth",
                "segments": [{"kind": "literal", "value": "<three>"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.literal("<four>"),
                "stage": 3,
            },
        ]
    )
    # Each stage's literal is the next stage's prefix, so the chain only
    # reaches "<four>" if every stage scanned the previous output.
    assert redactor.scrub("aaaxyz") == "<four>"


def test_stage_outside_the_range_is_refused() -> None:
    with pytest.raises(ValueError, match="stage"):
        tors.CompiledRedactor(
            [{"kind": "prefix", "name": "x", "prefixes": ["a"], "min_tail": 1, "stage": 4}]
        )

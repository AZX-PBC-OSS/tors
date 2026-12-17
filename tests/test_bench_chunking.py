"""Contract tests for the document-scale chunking benchmark tool."""

from __future__ import annotations

import sys
from types import SimpleNamespace

import bench_chunking
import pytest


@pytest.mark.parametrize(
    ("platform", "raw_maxrss", "expected_kib"),
    [
        ("darwin", 64 * 1024 * 1024, 64 * 1024),
        ("linux", 64 * 1024, 64 * 1024),
    ],
    ids=["darwin-bytes", "linux-kib"],
)
def test_child_rss_is_normalized_to_kib(
    monkeypatch: pytest.MonkeyPatch, platform: str, raw_maxrss: int, expected_kib: int
) -> None:
    """The peak-RSS column subtracts same-unit baselines and prints MiB, so
    Darwin's byte count must be converted while Linux's native KiB count must
    pass through unchanged."""
    monkeypatch.setattr(sys, "platform", platform)
    rusage = SimpleNamespace(ru_maxrss=raw_maxrss)

    assert bench_chunking._child_rss_kib(rusage) == expected_kib

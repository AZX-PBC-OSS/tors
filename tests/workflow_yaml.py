"""Shared fail-closed YAML loader for GitHub Actions workflow tests.

Uses ``yaml.BaseLoader`` so every scalar — including YAML 1.1 keyword keys
such as ``on``/``no``/``off``/``true`` and Python version numbers like
``3.14`` — stays an exact ``str``, and arbitrary YAML tags cannot instantiate
Python objects.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml


def workflow_paths(workflows_dir: Path) -> list[Path]:
    """Return every ``.yml`` and ``.yaml`` workflow file in sorted order."""
    return sorted(
        path
        for path in workflows_dir.iterdir()
        if path.suffix in {".yml", ".yaml"} and path.is_file()
    )


def load_workflow(workflow_path: Path) -> dict[str, Any]:
    """Parse a workflow file via ``yaml.BaseLoader`` and verify it is a mapping."""
    raw = yaml.load(workflow_path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    assert isinstance(raw, dict), (
        f"{workflow_path.name}: workflow document must parse as a YAML mapping, "
        f"got {type(raw).__name__}"
    )
    assert all(isinstance(key, str) for key in raw), (
        f"{workflow_path.name}: top-level workflow keys must be strings"
    )
    return raw


def load_workflow_jobs(workflow_path: Path) -> dict[str, dict[str, Any]]:
    """Return a workflow's ``jobs`` mapping, failing closed on missing or malformed layouts."""
    workflow = load_workflow(workflow_path)
    assert "jobs" in workflow, f"{workflow_path.name}: missing top-level 'jobs' section"
    raw_jobs = workflow["jobs"]
    assert isinstance(raw_jobs, dict) and raw_jobs, (
        f"{workflow_path.name}: 'jobs' must be a non-empty mapping, got {raw_jobs!r}"
    )
    jobs: dict[str, dict[str, Any]] = {}
    for job_id, job_body in raw_jobs.items():
        assert isinstance(job_id, str) and job_id, (
            f"{workflow_path.name}: invalid job id {job_id!r}"
        )
        assert isinstance(job_body, dict), (
            f"{workflow_path.name}:{job_id}: job body must be a mapping, "
            f"got {type(job_body).__name__}"
        )
        jobs[job_id] = job_body
    return jobs


def workflow_job(workflow_path: Path, job_name: str) -> dict[str, Any]:
    """Return one named job mapping from a GitHub Actions workflow."""
    jobs = load_workflow_jobs(workflow_path)
    assert job_name in jobs, f"{workflow_path.name} does not define job {job_name!r}"
    return jobs[job_name]


def _string_mapping(
    parent: Mapping[str, Any],
    field: str,
    *,
    context: str,
) -> dict[str, str]:
    if field not in parent:
        return {}
    raw = parent[field]
    assert isinstance(raw, dict), (
        f"{context}: '{field}' must be a mapping, got {type(raw).__name__}"
    )
    out: dict[str, str] = {}
    for key, value in raw.items():
        assert isinstance(key, str) and isinstance(value, str), (
            f"{context}: '{field}' entries must be string scalars, got {key!r}: {value!r}"
        )
        out[key] = value
    return out


def job_needs(job: Mapping[str, Any], *, context: str = "job") -> list[str]:
    """Return a job's ``needs`` dependencies, accepting scalar or list syntax."""
    raw = job.get("needs", [])
    if isinstance(raw, str):
        assert raw, f"{context}: 'needs' must not be empty"
        return [raw]
    assert isinstance(raw, list) and all(
        isinstance(item, str) and item for item in raw
    ), f"{context}: 'needs' must be a string or a list of strings, got {raw!r}"
    return list(raw)


def job_env(job: Mapping[str, Any], *, context: str = "job") -> dict[str, str]:
    """Return a job's ``env`` mapping (empty if omitted)."""
    return _string_mapping(job, "env", context=context)


def step_with(step: Mapping[str, Any], *, context: str = "step") -> dict[str, str]:
    """Return a step's ``with`` mapping (empty if omitted)."""
    return _string_mapping(step, "with", context=context)


def job_steps(job: Mapping[str, Any], *, context: str = "job") -> list[dict[str, Any]]:
    """Return a job's ``steps`` list (empty if the job omits ``steps``)."""
    if "steps" not in job:
        return []
    raw_steps = job["steps"]
    assert isinstance(raw_steps, list), (
        f"{context}: 'steps' must be a sequence, got {type(raw_steps).__name__}"
    )
    steps: list[dict[str, Any]] = []
    for index, step in enumerate(raw_steps):
        assert isinstance(step, dict), (
            f"{context}: step[{index}] must be a mapping, got {type(step).__name__}"
        )
        steps.append(step)
    return steps


def step_run(job: Mapping[str, Any], step_name: str, *, context: str = "job") -> str:
    """Return the ``run`` script body for the uniquely named step in ``job``."""
    matches = [
        step for step in job_steps(job, context=context) if step.get("name") == step_name
    ]
    assert len(matches) == 1, (
        f"{context}: expected exactly one step named {step_name!r}, found {len(matches)}"
    )
    run_body = matches[0].get("run")
    assert isinstance(run_body, str), f"{context}:{step_name}: step has no string 'run' body"
    return run_body


def uncommented_lines(script: str) -> str:
    """Return active (non-``#``-comment) lines of a shell script."""
    return "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))

"""Executable checks for CI workflow scripts."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parent.parent
_CI_WORKFLOW = _REPO / ".github/workflows/ci.yml"
_PUBLISH_WORKFLOW = _REPO / ".github/workflows/publish.yml"
_RELEASE_LOCK_SYNC_WORKFLOW = _REPO / ".github/workflows/release-lock-sync.yml"


_JOB_HEADER_RE = re.compile(r"(?m)^  (?=[A-Za-z_][A-Za-z0-9_-]*:)")


def _uncommented(block: str) -> str:
    """Return active (non-comment) lines of a YAML block or script."""
    return "\n".join(line for line in block.splitlines() if not line.lstrip().startswith("#"))


def _parse_job_blocks(workflow_text: str) -> list[tuple[str, str]]:
    """Return every top-level ``(job_name, block)`` from a workflow's ``jobs:`` section."""

    jobs_header = re.search(r"(?m)^jobs:\s*$", workflow_text)
    if jobs_header is None:
        return []
    jobs = workflow_text[jobs_header.end() :]
    next_top_level = re.search(r"(?m)^[A-Za-z_][A-Za-z0-9_-]*:", jobs)
    if next_top_level is not None:
        jobs = jobs[: next_top_level.start()]
    blocks = _JOB_HEADER_RE.split(jobs)
    out: list[tuple[str, str]] = []
    for block in blocks:
        if not block.strip():
            continue
        header_match = re.match(r"^([A-Za-z_][A-Za-z0-9_-]*):", block.splitlines()[0])
        if header_match is not None:
            out.append((header_match.group(1), block))
    return out


def _all_job_blocks(workflow_path: Path) -> list[tuple[str, str]]:
    """Return every top-level ``(job_name, block)`` from a GitHub Actions workflow."""
    return _parse_job_blocks(workflow_path.read_text(encoding="utf-8"))


def _job_block(workflow_path: Path, name: str) -> str:
    """Return a top-level job block from a GitHub Actions workflow without PyYAML."""

    matches = [block for job_name, block in _all_job_blocks(workflow_path) if job_name == name]
    assert len(matches) == 1, f"{workflow_path.name} does not have exactly one {name} job"
    return matches[0]


def _step_script(job: str, step_name: str) -> str:
    """Return a named step's `run: |` script body, dedented."""

    step = job.split(f"      - name: {step_name}\n", 1)[1]
    run = step.split("        run: |\n", 1)[1]
    script: list[str] = []
    for line in run.splitlines(keepends=True):
        if not line.startswith("          "):
            break
        script.append(line[10:])
    return "".join(script)


def _run_lean_graph_script(
    tmp_path: Path, tree: str, wasm_tree: str | None = None
) -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True)
    cargo = bin_dir / "cargo"
    cargo.write_text(
        "#!/bin/sh\n"
        'case "$*" in\n'
        "  *tors-wasm/Cargo.toml*) printf '%s\\n' \"$TORS_TEST_WASM_TREE\" ;;\n"
        "  *) printf '%s\\n' \"$TORS_TEST_TREE\" ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    cargo.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
    env["TORS_TEST_TREE"] = tree
    env["TORS_TEST_WASM_TREE"] = tree if wasm_tree is None else wasm_tree
    script = _step_script(_job_block(_CI_WORKFLOW, "lint"), "Lean graph stays WASM-clean")
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-o", "pipefail", "-c", script],
        cwd=_REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )


def test_lean_graph_step_rejects_a_forbidden_crate(tmp_path: Path) -> None:
    clean_wasm = "memchr v2.8.3\nunicode-normalization v0.1.25"
    clean = _run_lean_graph_script(tmp_path / "clean", "memchr v2.8.3", wasm_tree=clean_wasm)
    assert clean.returncode == 0, clean.stdout + clean.stderr

    forbidden = _run_lean_graph_script(tmp_path / "forbidden", "pyo3 v0.30.1", wasm_tree=clean_wasm)
    assert forbidden.returncode != 0, (
        "the forbidden-crate grep failed, but the following clean clock grep "
        "masked it and the workflow step exited zero"
    )

    lean_nfkc = _run_lean_graph_script(
        tmp_path / "lean-nfkc",
        "memchr v2.8.3\nunicode-normalization v0.1.25",
        wasm_tree=clean_wasm,
    )
    assert lean_nfkc.returncode != 0, (
        "unicode-normalization in the lean redaction,utf16 graph passed the lean-graph step"
    )

    wasm_forbidden = _run_lean_graph_script(
        tmp_path / "wasm-forbidden",
        "memchr v2.8.3",
        wasm_tree="unicode-normalization v0.1.25\nregex v1.11.1",
    )
    assert wasm_forbidden.returncode != 0, (
        "a forbidden crate in tors-wasm's normal graph passed the lean-graph step"
    )

    wasm_pin_drift = _run_lean_graph_script(
        tmp_path / "wasm-pin-drift",
        "memchr v2.8.3",
        wasm_tree="memchr v2.8.3\nunicode-normalization v0.1.26",
    )
    assert wasm_pin_drift.returncode != 0, (
        "a drifted unicode-normalization version in tors-wasm passed the lean-graph step"
    )


def test_release_lock_sync_rewrites_both_npm_lockfile_versions(tmp_path: Path) -> None:
    script = _uncommented(
        _step_script(
            _job_block(_RELEASE_LOCK_SYNC_WORKFLOW, "sync-locks"),
            "Refresh lockfiles to the release PR's versions",
        )
    )
    match = re.search(
        r"^\s*(\(cd tors-wasm/js && npm install --package-lock-only --ignore-scripts\))\s*$",
        script,
        re.MULTILINE,
    )
    assert match is not None, (
        "the release workflow's npm lock refresh is missing or changed directory"
    )
    command = match.group(1)

    manifest = json.loads((_REPO / "tors-wasm/js/package.json").read_text(encoding="utf-8"))
    released = "999.0.0"
    bumped_manifest = {k: v for k, v in manifest.items() if k != "devDependencies"}
    bumped_manifest["version"] = released

    package_root = tmp_path / "tors-wasm" / "js"
    package_root.mkdir(parents=True)
    (package_root / "package.json").write_text(
        json.dumps(bumped_manifest, indent=2) + "\n", encoding="utf-8"
    )
    (package_root / "package-lock.json").write_text(
        json.dumps(
            {
                "name": manifest["name"],
                "version": manifest["version"],
                "lockfileVersion": 3,
                "requires": True,
                "packages": {
                    "": {
                        "name": manifest["name"],
                        "version": manifest["version"],
                        "license": manifest["license"],
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    env = os.environ.copy()
    env["npm_config_offline"] = "true"
    run = subprocess.run(
        ["bash", "-e", "-o", "pipefail", "-c", command],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    assert run.returncode == 0, run.stderr
    lock = json.loads((package_root / "package-lock.json").read_text(encoding="utf-8"))
    assert lock["version"] == released
    assert lock["packages"][""]["version"] == released
    assert not (package_root / "node_modules").exists()


def _run_npm_publish_script(
    tmp_path: Path, view_status: int
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True)
    log = tmp_path / "npm.log"
    npm = bin_dir / "npm"
    npm.write_text(
        "#!/bin/sh\n"
        'printf \'%s\\n\' "$*" >> "$TORS_TEST_NPM_LOG"\n'
        'if [ "$1" = "view" ]; then exit "$TORS_TEST_VIEW_STATUS"; fi\n'
        "exit 0\n",
        encoding="utf-8",
    )
    npm.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
    env["TORS_TEST_NPM_LOG"] = str(log)
    env["TORS_TEST_VIEW_STATUS"] = str(view_status)
    script = _step_script(_job_block(_PUBLISH_WORKFLOW, "publish-npm"), "Publish")
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-o", "pipefail", "-c", script],
        cwd=_REPO / "tors-wasm" / "js",
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result, log.read_text(encoding="utf-8").splitlines() if log.exists() else []


def test_npm_publish_step_is_idempotent_and_uses_provenance_flags(tmp_path: Path) -> None:
    manifest = json.loads((_REPO / "tors-wasm/js/package.json").read_text(encoding="utf-8"))
    spec = f"{manifest['name']}@{manifest['version']}"

    published, calls = _run_npm_publish_script(tmp_path / "published", view_status=0)
    assert published.returncode == 0, published.stderr
    assert calls == [f"view {spec} version"]

    unpublished, calls = _run_npm_publish_script(tmp_path / "unpublished", view_status=1)
    assert unpublished.returncode == 0, unpublished.stderr
    assert calls == [
        f"view {spec} version",
        "publish . --ignore-scripts --provenance --access public",
    ]


def _workflow_paths(workflows_dir: Path) -> list[Path]:
    return sorted(
        path
        for path in workflows_dir.iterdir()
        if path.suffix in {".yml", ".yaml"} and path.is_file()
    )


def _unquote_yaml_scalar(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] in {"'", '"'}:
        end = value.find(value[0], 1)
        if end != -1:
            return value[1:end]
    return value.split(" #", 1)[0].strip()


def _assert_setup_uv_jobs_pin_uv_python(workflow: Path) -> list[str]:
    checked: list[str] = []
    for job_name, block in _all_job_blocks(workflow):
        active = _uncommented(block)
        setup_uv = re.search(
            r"uses:\s*astral-sh/setup-uv@\S+[\s\S]*?(?=\n      - |\Z)",
            active,
        )
        if setup_uv is None:
            continue
        py_match = re.search(r"(?m)^\s+python-version:\s*(.+?)\s*$", setup_uv.group(0))
        if py_match is None:
            continue
        expected = _unquote_yaml_scalar(py_match.group(1))
        job_header = active.split("\n    steps:\n", 1)[0]
        env_match = re.search(r"(?m)^      UV_PYTHON:\s*(.+?)\s*$", job_header)
        assert env_match is not None, (
            f"{workflow.name}:{job_name} sets setup-uv python-version={expected!r} "
            "without job-level UV_PYTHON (repo-root .python-version would override uv)"
        )
        actual = _unquote_yaml_scalar(env_match.group(1))
        assert actual == expected, (
            f"{workflow.name}:{job_name} UV_PYTHON={actual!r} != "
            f"setup-uv python-version={expected!r}"
        )
        checked.append(job_name)
    return checked


def test_setup_uv_python_version_jobs_pin_matching_uv_python() -> None:
    """With a repo-root ``.python-version`` committed, ``uv`` gives that file
    precedence over ``PATH``. Every workflow job that passes ``python-version:``
    to ``astral-sh/setup-uv`` must also set job-level ``UV_PYTHON`` to the same
    version/expression so matrix legs and pinned jobs are never silently
    overridden to the local developer pin."""

    assert (_REPO / ".python-version").is_file()
    checked: list[tuple[str, str]] = []
    for workflow in _workflow_paths(_REPO / ".github/workflows"):
        for job_name in _assert_setup_uv_jobs_pin_uv_python(workflow):
            checked.append((workflow.name, job_name))

    assert set(checked) >= {
        ("ci.yml", "test"),
        ("ci.yml", "test-heavy"),
        ("wasm.yml", "pyodide"),
    }


def test_workflow_guard_checks_underscore_and_mixed_case_job_ids(tmp_path: Path) -> None:
    """GitHub job IDs allow letters, digits, hyphens, and underscores (starting
    with a letter or underscore). A job like ``test_heavy`` following a compliant
    job must be parsed as its own block and fail the guard when ``UV_PYTHON`` is
    omitted."""

    missing_pin = tmp_path / "ci_custom.yaml"
    missing_pin.write_text(
        "name: Synthetic\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    env:\n"
        '      UV_PYTHON: "3.13"\n'
        "    steps:\n"
        "      - uses: astral-sh/setup-uv@v10\n"
        "        with:\n"
        '          python-version: "3.13"\n'
        "  test_heavy:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: astral-sh/setup-uv@v10\n"
        "        with:\n"
        '          python-version: "3.12"\n'
        "  _Verify_314:\n"
        "    runs-on: ubuntu-latest\n"
        "    env:\n"
        '      UV_PYTHON: "3.14" # matches setup-uv\n'
        "    steps:\n"
        "      - uses: astral-sh/setup-uv@v10\n"
        "        with:\n"
        '          python-version: "3.14" # pinned\n',
        encoding="utf-8",
    )

    assert _workflow_paths(tmp_path) == [missing_pin]
    assert [name for name, _ in _all_job_blocks(missing_pin)] == [
        "test",
        "test_heavy",
        "_Verify_314",
    ]
    assert _job_block(missing_pin, "test_heavy").startswith("test_heavy:")

    with pytest.raises(AssertionError, match=r"ci_custom\.yaml:test_heavy.*UV_PYTHON"):
        _assert_setup_uv_jobs_pin_uv_python(missing_pin)

    fixed_pin = tmp_path / "ci_fixed.yaml"
    fixed_pin.write_text(
        missing_pin.read_text(encoding="utf-8").replace(
            "  test_heavy:\n    runs-on: ubuntu-latest\n    steps:\n",
            "  test_heavy:\n"
            "    runs-on: ubuntu-latest\n"
            "    env:\n"
            '      UV_PYTHON: "3.12"\n'
            "    steps:\n",
            1,
        ),
        encoding="utf-8",
    )
    assert _assert_setup_uv_jobs_pin_uv_python(fixed_pin) == [
        "test",
        "test_heavy",
        "_Verify_314",
    ]

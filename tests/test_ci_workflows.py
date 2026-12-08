"""Executable checks and structural guards for GitHub Actions workflows."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from workflow_yaml import (
    job_env,
    job_steps,
    load_workflow_jobs,
    step_run,
    step_with,
    uncommented_lines,
    workflow_job,
    workflow_paths,
)

_REPO = Path(__file__).resolve().parent.parent
_CI_WORKFLOW = _REPO / ".github/workflows/ci.yml"
_PUBLISH_WORKFLOW = _REPO / ".github/workflows/publish.yml"
_RELEASE_LOCK_SYNC_WORKFLOW = _REPO / ".github/workflows/release-lock-sync.yml"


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
    script = step_run(
        workflow_job(_CI_WORKFLOW, "lint"),
        "Lean graph stays WASM-clean",
        context="ci.yml:lint",
    )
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

    # The .msg engine's container and CRC crates ship only with `documents`:
    # a regression that reaches either lean graph through that feature must
    # fail, on the root graph and on tors-wasm's own copy of the guard.
    for crate in ("cfb v0.14.4", "crc32fast v1.5.6"):
        name = crate.split()[0]
        lean_documents = _run_lean_graph_script(
            tmp_path / f"lean-{name}",
            f"memchr v2.8.3\n{crate}",
            wasm_tree=clean_wasm,
        )
        assert lean_documents.returncode != 0, (
            f"{name} in the lean redaction,utf16 graph passed the lean-graph step"
        )
        wasm_documents = _run_lean_graph_script(
            tmp_path / f"wasm-{name}",
            "memchr v2.8.3",
            wasm_tree=f"{clean_wasm}\n{crate}",
        )
        assert wasm_documents.returncode != 0, (
            f"{name} in tors-wasm's normal graph passed the lean-graph step"
        )


def test_fuzz_loops_run_the_same_targets_and_supply_msg_seeds(tmp_path: Path) -> None:
    """The local and automated loops execute one target sequence, and the
    dedicated message target receives its real seed directory."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    cargo = bin_dir / "cargo"
    cargo.write_text(
        "#!/bin/sh\n"
        "{\n"
        "  printf 'call'\n"
        '  for arg in "$@"; do printf \' %s\' "$arg"; done\n'
        "  printf '\\n'\n"
        '} >> "$TORS_TEST_CARGO_LOG"\n',
        encoding="utf-8",
    )
    cargo.chmod(0o755)
    shutil.copy2(_REPO / "Makefile", tmp_path / "Makefile")
    seeds = tmp_path / "fuzz/seeds/documents_msg"
    seeds.mkdir(parents=True)
    (seeds / "message.msg").write_bytes(b"seed")

    def run(label: str, command: list[str], cwd: Path) -> list[list[str]]:
        log = tmp_path / f"{label}.log"
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
        env["TORS_TEST_CARGO_LOG"] = str(log)
        done = subprocess.run(
            command,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert done.returncode == 0, done.stdout + done.stderr
        return [line.split()[1:] for line in log.read_text(encoding="utf-8").splitlines()]

    make_calls = run(
        "make",
        [shutil.which("make") or "make", "--no-print-directory", "fuzz-quick"],
        tmp_path,
    )
    ci_script = step_run(
        workflow_job(_CI_WORKFLOW, "fuzz-smoke"),
        "Fuzz (15s per target)",
        context="ci.yml:fuzz-smoke",
    )
    ci_calls = run(
        "ci",
        ["bash", "--noprofile", "--norc", "-o", "pipefail", "-c", ci_script],
        tmp_path / "fuzz",
    )
    weekly_script = step_run(
        workflow_job(_REPO / ".github/workflows/fuzz.yml", "fuzz"),
        "Fuzz (30s per target)",
        context="fuzz.yml:fuzz",
    )
    weekly_calls = run(
        "weekly",
        ["bash", "--noprofile", "--norc", "-o", "pipefail", "-c", weekly_script],
        tmp_path / "fuzz",
    )

    target_sequences = [
        [call[3] for call in calls] for calls in (make_calls, ci_calls, weekly_calls)
    ]
    assert target_sequences[0] == target_sequences[1] == target_sequences[2]
    assert "documents_msg" in target_sequences[0]
    for calls in (make_calls, ci_calls, weekly_calls):
        msg = next(call for call in calls if call[3] == "documents_msg")
        assert any(arg.endswith("seeds/documents_msg") for arg in msg), msg


def test_release_lock_sync_rewrites_both_npm_lockfile_versions(tmp_path: Path) -> None:
    script = uncommented_lines(
        step_run(
            workflow_job(_RELEASE_LOCK_SYNC_WORKFLOW, "sync-locks"),
            "Refresh lockfiles to the release PR's versions",
            context="release-lock-sync.yml:sync-locks",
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
    script = step_run(
        workflow_job(_PUBLISH_WORKFLOW, "publish-npm"),
        "Publish",
        context="publish.yml:publish-npm",
    )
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


def _assert_setup_uv_jobs_pin_uv_python(workflow: Path) -> list[str]:
    checked: list[str] = []
    for job_name, job in load_workflow_jobs(workflow).items():
        context = f"{workflow.name}:{job_name}"
        pinned_in_job = False
        for step in job_steps(job, context=context):
            uses = step.get("uses")
            if not isinstance(uses, str) or not uses.startswith("astral-sh/setup-uv@"):
                continue
            inputs = step_with(step, context=context)
            if "python-version" not in inputs:
                continue
            expected = inputs["python-version"]
            assert expected, f"{context}: setup-uv python-version must not be empty"
            env = job_env(job, context=context)
            assert "UV_PYTHON" in env, (
                f"{context} sets setup-uv python-version={expected!r} "
                "without job-level UV_PYTHON (repo-root .python-version would override uv)"
            )
            actual = env["UV_PYTHON"]
            assert actual == expected, (
                f"{context} UV_PYTHON={actual!r} != setup-uv python-version={expected!r}"
            )
            pinned_in_job = True
        if pinned_in_job:
            checked.append(job_name)
    return checked


def test_setup_uv_python_version_jobs_pin_matching_uv_python() -> None:
    """With a repo-root ``.python-version`` committed, ``uv`` gives that file
    precedence over ``PATH``. Every workflow job that passes ``python-version:``
    to ``astral-sh/setup-uv`` must also set job-level ``UV_PYTHON`` to the same
    version/expression so matrix legs and pinned jobs are never silently
    overridden to the local developer pin."""

    assert (_REPO / ".python-version").is_file()
    checked: dict[str, list[str]] = {}
    for workflow in workflow_paths(_REPO / ".github/workflows"):
        jobs = _assert_setup_uv_jobs_pin_uv_python(workflow)
        if jobs:
            checked[workflow.name] = jobs

    assert checked == {
        "ci.yml": ["test", "test-heavy"],
        "wasm.yml": ["pyodide"],
    }


def test_workflow_paths_discovers_both_yml_and_yaml_extensions(tmp_path: Path) -> None:
    yml = tmp_path / "a.yml"
    yaml_file = tmp_path / "b.yaml"
    ignored = tmp_path / "README.md"
    nested_dir = tmp_path / "sub.yaml"
    yml.write_text("", encoding="utf-8")
    yaml_file.write_text("", encoding="utf-8")
    ignored.write_text("", encoding="utf-8")
    nested_dir.mkdir()

    assert workflow_paths(tmp_path) == [yml, yaml_file]


def test_workflow_guard_checks_underscore_mixed_case_and_keyword_job_ids(
    tmp_path: Path,
) -> None:
    """GitHub job IDs allow letters, digits, hyphens, underscores, mixed case,
    and YAML 1.1 keyword spellings like ``no``. Each job must be isolated as its
    own mapping so a missing ``UV_PYTHON`` fails the guard and a successor job
    cannot bleed into its predecessor."""

    missing_pin = tmp_path / "ci_custom.yaml"
    missing_pin.write_text(
        "name: Synthetic\n"
        "on: push\n"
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
        '      UV_PYTHON: "3.14"\n'
        "    steps:\n"
        "      - uses: astral-sh/setup-uv@v10\n"
        "        with:\n"
        '          python-version: "3.14"\n'
        "  no:\n"
        "    runs-on: ubuntu-latest\n"
        "    env:\n"
        "      UV_PYTHON: 3.12\n"
        "    steps:\n"
        "      - uses: astral-sh/setup-uv@v10\n"
        "        with:\n"
        "          python-version: 3.12\n",
        encoding="utf-8",
    )

    assert list(load_workflow_jobs(missing_pin)) == [
        "test",
        "test_heavy",
        "_Verify_314",
        "no",
    ]
    assert job_env(workflow_job(missing_pin, "test_heavy")) == {}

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
        "no",
    ]


def test_workflow_guard_handles_four_space_indentation_and_inline_comments(
    tmp_path: Path,
) -> None:
    """Four-space indentation, inline comments on ``jobs:``, and trailing
    comments on scalar values are valid YAML and must be inspected rather than
    silently skipped."""

    four_space = tmp_path / "four_space.yml"
    four_space.write_text(
        "name: FourSpace\n"
        "jobs:\n"
        "    verify:\n"
        "        runs-on: ubuntu-latest\n"
        "        steps:\n"
        "            - uses: astral-sh/setup-uv@v10\n"
        "              with:\n"
        '                  python-version: "3.14" # pinned\n',
        encoding="utf-8",
    )
    with pytest.raises(AssertionError, match=r"four_space\.yml:verify.*UV_PYTHON"):
        _assert_setup_uv_jobs_pin_uv_python(four_space)

    commented_jobs = tmp_path / "commented_jobs.yaml"
    commented_jobs.write_text(
        "name: CommentedJobs\n"
        "jobs: # the CI lanes\n"
        "    verify:\n"
        "        runs-on: ubuntu-latest\n"
        "        env:\n"
        '            UV_PYTHON: "3.13" # mismatched\n'
        "        steps:\n"
        "            - uses: astral-sh/setup-uv@v10\n"
        "              with:\n"
        '                  python-version: "3.14" # pinned\n',
        encoding="utf-8",
    )
    with pytest.raises(AssertionError, match=r"commented_jobs\.yaml:verify.*UV_PYTHON"):
        _assert_setup_uv_jobs_pin_uv_python(commented_jobs)

    valid_commented = tmp_path / "valid_commented.yaml"
    valid_commented.write_text(
        commented_jobs.read_text(encoding="utf-8").replace(
            'UV_PYTHON: "3.13" # mismatched',
            'UV_PYTHON: "3.14" # matches setup-uv',
            1,
        ),
        encoding="utf-8",
    )
    assert _assert_setup_uv_jobs_pin_uv_python(valid_commented) == ["verify"]


@pytest.mark.parametrize(
    ("filename", "body"),
    [
        ("missing_jobs.yml", "name: Empty\non: push\n"),
        ("empty_jobs_comment.yml", "name: Empty\njobs: # comment only\n"),
        ("empty_jobs_map.yml", "name: Empty\njobs: {}\n"),
        ("jobs_list.yml", "name: Bad\njobs:\n  - lint\n"),
        ("non_mapping_job.yml", "name: Bad\njobs:\n  lint: not-a-mapping\n"),
        ("non_mapping_doc.yml", "- just-a-sequence\n"),
    ],
    ids=[
        "missing-jobs",
        "empty-jobs-comment",
        "empty-jobs-map",
        "jobs-sequence",
        "non-mapping-job",
        "non-mapping-doc",
    ],
)
def test_workflow_loader_fails_closed_on_malformed_jobs(
    tmp_path: Path, filename: str, body: str
) -> None:
    """Missing, empty, or structurally invalid ``jobs:`` sections must fail
    closed rather than returning an empty job list that passes the guard."""

    workflow = tmp_path / filename
    workflow.write_text(body, encoding="utf-8")
    with pytest.raises(AssertionError):
        _assert_setup_uv_jobs_pin_uv_python(workflow)

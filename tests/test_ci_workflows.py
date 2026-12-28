"""Executable checks and structural guards for GitHub Actions workflows."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tomllib
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from workflow_yaml import (
    job_env,
    job_needs,
    job_steps,
    load_workflow,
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
_FUZZ_MANIFEST = _REPO / "fuzz/Cargo.toml"
_FUZZ_WORKFLOW = _REPO / ".github/workflows/fuzz.yml"
_CI_FUZZ_LANE = (_CI_WORKFLOW, "fuzz-smoke", "Fuzz (15s per target)")
_WEEKLY_FUZZ_LANE = (_FUZZ_WORKFLOW, "fuzz", "Fuzz (30s per target)")
_FUZZ_LANES = (_CI_FUZZ_LANE, _WEEKLY_FUZZ_LANE)
# The two PDF harnesses stay built and committed as repro cases but never run:
# both SIGSEGV on the known upstream pdf_oxide 0.3.78 parse recursion (no depth
# cap) and join the run lists when upstream ships one. Every other '[[bin]]'
# target in the manifest must run in every fuzz loop.
_FUZZ_EXCLUDED_TARGETS = frozenset({"documents_inspect", "documents_markdown"})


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

    # The .msg engine's container and CRC crates ship only with `documents`,
    # ryu-js only with `full`, and legible/url/data-url/imagesize only with
    # `documents` (the HTML main-content adapter, link resolver, data-URL
    # parser, and header-only image prober): a regression that reaches either
    # lean graph through a feature must fail, on the root graph and on
    # tors-wasm's own copy of the guard.
    for crate in (
        "cfb v0.14.4",
        "crc32fast v1.5.6",
        "ryu-js v1.0.4",
        "legible v0.5.1",
        "url v2.5.9",
        "data-url v0.3.2",
        "imagesize v0.15.0",
    ):
        name = crate.split()[0]
        lean_hit = _run_lean_graph_script(
            tmp_path / f"lean-{name}",
            f"memchr v2.8.3\n{crate}",
            wasm_tree=clean_wasm,
        )
        assert lean_hit.returncode != 0, (
            f"{name} in the lean redaction,utf16 graph passed the lean-graph step"
        )
        wasm_hit = _run_lean_graph_script(
            tmp_path / f"wasm-{name}",
            "memchr v2.8.3",
            wasm_tree=f"{clean_wasm}\n{crate}",
        )
        assert wasm_hit.returncode != 0, (
            f"{name} in tors-wasm's normal graph passed the lean-graph step"
        )


def test_fuzz_loops_run_the_same_targets_and_supply_curated_seeds(
    tmp_path: Path,
) -> None:
    """The local and automated loops execute one target sequence, and each
    target with a seed directory receives it."""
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
    seeded_targets = (
        "documents_msg",
        "documents_nonpdf",
        "documents_vtt",
        "jcs",
        "fuzzy_align_tokens",
        "chunk_markdown",
        "page_furniture",
        "html_links",
        "html_main_content",
        "documents_images_ooxml",
        "documents_images_html",
    )
    for target in seeded_targets:
        seeds = tmp_path / "fuzz/seeds" / target
        seeds.mkdir(parents=True)
        (seeds / "seed").write_bytes(b"seed")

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
        "make-quick",
        [shutil.which("make") or "make", "--no-print-directory", "fuzz-quick"],
        tmp_path,
    )
    make_full_calls = run(
        "make-full",
        [shutil.which("make") or "make", "--no-print-directory", "fuzz"],
        tmp_path,
    )
    ci_script = _fuzz_step_script(*_CI_FUZZ_LANE)
    ci_calls = run(
        "ci",
        ["bash", "--noprofile", "--norc", "-o", "pipefail", "-c", ci_script],
        tmp_path / "fuzz",
    )
    weekly_script = _fuzz_step_script(*_WEEKLY_FUZZ_LANE)
    weekly_calls = run(
        "weekly",
        ["bash", "--noprofile", "--norc", "-o", "pipefail", "-c", weekly_script],
        tmp_path / "fuzz",
    )

    all_runs = (
        ("make-quick", make_calls),
        ("make-full", make_full_calls),
        ("ci", ci_calls),
        ("weekly", weekly_calls),
    )
    # Every fuzz loop must pass `-O` uniformly before the target name so
    # fuzz/Cargo.toml's [profile.release] and [profile.release.package.office_oxide]
    # control debug assertions and overflow checks per package in one shared build.
    for label, calls in all_runs:
        for call in calls:
            assert call[:4] == ["+nightly", "fuzz", "run", "-O"], (
                f"{label} fuzz call did not pass uniform -O before target: {call}"
            )

    target_sequences = [[call[4] for call in calls] for _, calls in all_runs]
    assert target_sequences[0] == target_sequences[1] == target_sequences[2] == target_sequences[3]
    # The shared executed sequence is also complete against fuzz/Cargo.toml's
    # '[[bin]]' source of truth, so a target added to the manifest cannot be
    # omitted from every run list and an unknown name cannot ship in all of them.
    _assert_fuzz_run_lists_match_manifest(
        _FUZZ_MANIFEST, {"executed fuzz loops": target_sequences[0]}
    )
    for target in seeded_targets:
        assert target in target_sequences[0], (
            f"{target} is missing from the shared fuzz target sequence"
        )
    for label, calls in all_runs:
        for target in seeded_targets:
            call = next(call for call in calls if call[4] == target)
            assert any(arg.endswith(f"seeds/{target}") for arg in call), (
                f"{label} ran {target} without its curated seeds: {call}"
            )


def _fuzz_manifest_bin_targets(manifest_path: Path) -> list[str]:
    """Return the fuzz manifest's '[[bin]]' target names, failing closed on a
    manifest that cannot serve as the run lists' source of truth."""
    try:
        manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as error:
        raise AssertionError(f"{manifest_path}: fuzz manifest does not parse: {error}") from error
    bins = manifest.get("bin")
    assert isinstance(bins, list) and bins, (
        f"{manifest_path}: missing or empty '[[bin]]' section; the fuzz run-list guard "
        "needs the manifest's fuzz binaries as its source of truth"
    )
    names: list[str] = []
    seen: set[str] = set()
    duplicates: set[str] = set()
    for entry in bins:
        assert isinstance(entry, dict), (
            f"{manifest_path}: every '[[bin]]' entry must be a table, got {entry!r}"
        )
        name = entry.get("name")
        assert isinstance(name, str) and name, (
            f"{manifest_path}: every '[[bin]]' entry needs a non-empty name, got {entry!r}"
        )
        if name in seen:
            duplicates.add(name)
        seen.add(name)
        names.append(name)
    assert not duplicates, (
        f"{manifest_path}: duplicate '[[bin]]' name(s) {sorted(duplicates)}; each fuzz "
        "binary must be declared exactly once"
    )
    return names


def _makefile_fuzz_targets() -> list[str]:
    """Return the Makefile's one-line FUZZ_TARGETS run list."""
    makefile = (_REPO / "Makefile").read_text(encoding="utf-8")
    match = re.search(r"^FUZZ_TARGETS\s*:?=\s*(\S.*)$", makefile, re.MULTILINE)
    assert match is not None, "Makefile no longer defines a one-line FUZZ_TARGETS list"
    targets = match.group(1).split()
    assert targets, "Makefile FUZZ_TARGETS is empty"
    return targets


def _fuzz_step_script(workflow_path: Path, job_name: str, step_name: str) -> str:
    """Return a fuzz step's run script, failing closed on job or step
    conditions and failure tolerance."""
    context = f"{workflow_path.name}:{job_name}"
    job = workflow_job(workflow_path, job_name)
    assert "if" not in job and "continue-on-error" not in job, (
        f"{context}: fuzz job must fail closed; a job condition could skip the fuzz "
        "lane and continue-on-error could hide crashes"
    )
    matches = [
        step for step in job_steps(job, context=context) if step.get("name") == step_name
    ]
    assert len(matches) == 1, (
        f"{context}: expected exactly one step named {step_name!r}, found {len(matches)}"
    )
    step = matches[0]
    assert "if" not in step and "continue-on-error" not in step, (
        f"{context}: fuzz step must fail closed; a step condition could skip the fuzz "
        "loop and continue-on-error could hide crashes"
    )
    return step_run(job, step_name, context=context)


def _workflow_fuzz_targets(workflow_path: Path, job_name: str, step_name: str) -> list[str]:
    """Return the target list of a workflow step's 'for t in ...; do' fuzz loop."""
    script = _fuzz_step_script(workflow_path, job_name, step_name)
    match = re.search(
        r"^for\s+t\s+in\s+(.+?)\s*;\s*do\s*$", uncommented_lines(script), re.MULTILINE
    )
    assert match is not None, (
        f"{workflow_path.name}:{job_name}: the fuzz loop no longer iterates a literal "
        "'for t in ...; do' target list"
    )
    targets = match.group(1).split()
    assert targets, (
        f"{workflow_path.name}:{job_name}: the fuzz loop iterates an empty target list"
    )
    return targets


def _assert_fuzz_run_lists_match_manifest(
    manifest_path: Path, run_lists: Mapping[str, Sequence[str]]
) -> None:
    """Require each executed fuzz run list to agree bidirectionally with the
    fuzz manifest's '[[bin]]' source of truth, minus the documented
    upstream-blocked harnesses. Fails on an omitted manifest target, an
    unknown listed target, a duplicate entry, a stale exclusion, or an
    excluded target that also appears in a run list."""
    manifest_targets = _fuzz_manifest_bin_targets(manifest_path)
    known = set(manifest_targets)
    runnable = known - _FUZZ_EXCLUDED_TARGETS

    stale_exclusions = sorted(_FUZZ_EXCLUDED_TARGETS - known)
    assert not stale_exclusions, (
        f"{manifest_path}: documented exclusion(s) {stale_exclusions} no longer exist as "
        "'[[bin]]' entries; drop them from the exclusion set"
    )

    for label, targets in run_lists.items():
        counts = Counter(targets)
        duplicates = sorted(target for target, count in counts.items() if count > 1)
        assert not duplicates, (
            f"{label}: duplicate fuzz target(s) {duplicates}; each target must run exactly once"
        )
        unknown = sorted(counts.keys() - known)
        assert not unknown, (
            f"{label}: fuzz target(s) {unknown} do not exist as '[[bin]]' entries in "
            f"{manifest_path}; fix the spelling or drop them"
        )
        excluded = sorted(counts.keys() & _FUZZ_EXCLUDED_TARGETS)
        assert not excluded, (
            f"{label}: fuzz target(s) {excluded} are documented as upstream-blocked "
            "(pdf_oxide uncapped parse recursion) and must stay out of the run lists"
        )
        missing = sorted(runnable - counts.keys())
        assert not missing, (
            f"{label}: fuzz target(s) {missing} exist in {manifest_path} but never run; "
            "add them to this run list or document an exclusion"
        )


def test_fuzz_run_lists_match_the_fuzz_manifest() -> None:
    """Every fuzz '[[bin]]' target runs in all three run lists except the two
    harnesses documented as upstream-blocked, and no list runs an unknown or
    duplicated target."""
    _assert_fuzz_run_lists_match_manifest(
        _FUZZ_MANIFEST,
        {
            "Makefile FUZZ_TARGETS": _makefile_fuzz_targets(),
            "ci.yml fuzz-smoke": _workflow_fuzz_targets(*_CI_FUZZ_LANE),
            "fuzz.yml fuzz": _workflow_fuzz_targets(*_WEEKLY_FUZZ_LANE),
        },
    )


@pytest.mark.parametrize(
    ("workflow_path", "job_name", "step_name"),
    _FUZZ_LANES,
    ids=("ci-fuzz-smoke", "weekly-fuzz"),
)
@pytest.mark.parametrize(
    "job_override", ["if: false", "continue-on-error: true"], ids=["skipped", "ignored-failure"]
)
def test_fuzz_jobs_must_fail_closed(
    tmp_path: Path,
    workflow_path: Path,
    job_name: str,
    step_name: str,
    job_override: str,
) -> None:
    workflow = tmp_path / workflow_path.name
    workflow.write_text(
        "jobs:\n"
        f"  {job_name}:\n"
        f"    {job_override}\n"
        "    steps:\n"
        f"      - name: {step_name}\n"
        "        run: |\n"
        "          set -e\n"
        "          for t in decode_utf8; do\n"
        '            cargo +nightly fuzz run -O "$t"\n'
        "          done\n",
        encoding="utf-8",
    )

    with pytest.raises(AssertionError, match="fuzz job must fail closed"):
        _workflow_fuzz_targets(workflow, job_name, step_name)
    with pytest.raises(AssertionError, match="fuzz job must fail closed"):
        _fuzz_step_script(workflow, job_name, step_name)


@pytest.mark.parametrize(
    ("workflow_path", "job_name", "step_name"),
    _FUZZ_LANES,
    ids=("ci-fuzz-smoke", "weekly-fuzz"),
)
@pytest.mark.parametrize(
    "step_override",
    ["if: false", "continue-on-error: true"],
    ids=["skipped", "ignored-failure"],
)
def test_fuzz_steps_must_fail_closed(
    tmp_path: Path,
    workflow_path: Path,
    job_name: str,
    step_name: str,
    step_override: str,
) -> None:
    workflow = tmp_path / workflow_path.name
    workflow.write_text(
        "jobs:\n"
        f"  {job_name}:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - name: {step_name}\n"
        f"        {step_override}\n"
        "        run: |\n"
        "          set -e\n"
        "          for t in decode_utf8; do\n"
        '            cargo +nightly fuzz run -O "$t"\n'
        "          done\n",
        encoding="utf-8",
    )

    with pytest.raises(AssertionError, match="fuzz step must fail closed"):
        _workflow_fuzz_targets(workflow, job_name, step_name)
    with pytest.raises(AssertionError, match="fuzz step must fail closed"):
        _fuzz_step_script(workflow, job_name, step_name)


def test_weekly_fuzz_schedule_is_pinned() -> None:
    workflow = load_workflow(_FUZZ_WORKFLOW)
    triggers = workflow.get("on")
    assert isinstance(triggers, dict), f"{_FUZZ_WORKFLOW.name}: missing 'on' trigger mapping"
    schedules = triggers.get("schedule")
    assert isinstance(schedules, list) and schedules, (
        f"{_FUZZ_WORKFLOW.name}: missing weekly 'schedule' trigger"
    )
    crons: list[str] = []
    for entry in schedules:
        assert isinstance(entry, dict) and isinstance(entry.get("cron"), str), (
            f"{_FUZZ_WORKFLOW.name}: malformed schedule entry {entry!r}"
        )
        crons.append(entry["cron"])
    assert crons == ["20 3 * * 1"], (
        f"{_FUZZ_WORKFLOW.name}: weekly fuzz schedule must be 20 3 * * 1, got {crons!r}"
    )


@pytest.mark.parametrize("loop", ["make-quick", "make-full", "ci-smoke", "weekly"])
def test_fuzz_loops_fail_and_stop_on_the_first_failing_target(
    tmp_path: Path, loop: str
) -> None:
    workspace = tmp_path / loop
    workspace.mkdir()
    bin_dir = tmp_path / f"{loop}-bin"
    bin_dir.mkdir()
    log = tmp_path / f"{loop}-cargo.log"
    cargo = bin_dir / "cargo"
    cargo.write_text(
        "#!/bin/sh\n"
        'printf \'%s\\n\' "$*" >> "$TORS_TEST_CARGO_LOG"\n'
        "exit 1\n",
        encoding="utf-8",
    )
    cargo.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
    env["TORS_TEST_CARGO_LOG"] = str(log)
    if loop in {"make-quick", "make-full"}:
        shutil.copy2(_REPO / "Makefile", workspace / "Makefile")
        target = "fuzz-quick" if loop == "make-quick" else "fuzz"
        command = [shutil.which("make") or "make", "--no-print-directory", target]
        cwd = workspace
        expected_first = _makefile_fuzz_targets()[0]
    else:
        fuzz_dir = workspace / "fuzz"
        fuzz_dir.mkdir()
        lane = _CI_FUZZ_LANE if loop == "ci-smoke" else _WEEKLY_FUZZ_LANE
        script = _fuzz_step_script(*lane)
        command = ["bash", "--noprofile", "--norc", "-o", "pipefail", "-c", script]
        cwd = fuzz_dir
        expected_first = _workflow_fuzz_targets(*lane)[0]
    done = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    assert done.returncode != 0, (
        f"{loop} did not fail on a failing cargo: {done.stdout + done.stderr}"
    )
    calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    assert len(calls) == 1, f"{loop} ran later targets after a failure: {calls}"
    assert calls[0].split()[4] == expected_first, (
        f"{loop} did not first run {expected_first}: {calls[0]}"
    )


def test_fuzz_manifest_guard_fails_closed(tmp_path: Path) -> None:
    """Each way a run list can drift from fuzz/Cargo.toml fails with an
    actionable error naming the drifted target."""

    def write_manifest(names: list[str]) -> Path:
        manifest = tmp_path / "Cargo.toml"
        manifest.write_text(
            "".join(
                f'[[bin]]\nname = "{name}"\npath = "fuzz_targets/{name}.rs"\n' for name in names
            ),
            encoding="utf-8",
        )
        return manifest

    # Baseline: two runnable targets plus the two documented upstream-blocked
    # harnesses, with the runnable pair in the run list.
    sound = write_manifest(
        ["decode_utf8", "chunk_cdc", "documents_inspect", "documents_markdown"]
    )
    _assert_fuzz_run_lists_match_manifest(sound, {"run": ["decode_utf8", "chunk_cdc"]})

    omitted = write_manifest(
        ["decode_utf8", "chunk_cdc", "documents_inspect", "documents_markdown", "new_target"]
    )
    with pytest.raises(AssertionError, match=r"run.*'new_target'.*never run"):
        _assert_fuzz_run_lists_match_manifest(omitted, {"run": ["decode_utf8", "chunk_cdc"]})

    unknown = write_manifest(["decode_utf8", "documents_inspect", "documents_markdown"])
    with pytest.raises(AssertionError, match=r"'not_a_target'.*do not exist"):
        _assert_fuzz_run_lists_match_manifest(unknown, {"run": ["decode_utf8", "not_a_target"]})

    with pytest.raises(AssertionError, match="duplicate fuzz target.*'decode_utf8'"):
        _assert_fuzz_run_lists_match_manifest(
            sound, {"run": ["decode_utf8", "decode_utf8", "chunk_cdc"]}
        )

    stale = write_manifest(["decode_utf8", "documents_markdown"])
    with pytest.raises(AssertionError, match="'documents_inspect'.*no longer exist"):
        _assert_fuzz_run_lists_match_manifest(stale, {"run": ["decode_utf8"]})

    overlapping = write_manifest(
        ["decode_utf8", "documents_inspect", "documents_markdown"]
    )
    with pytest.raises(AssertionError, match="'documents_inspect'.*upstream-blocked"):
        _assert_fuzz_run_lists_match_manifest(
            overlapping, {"run": ["decode_utf8", "documents_inspect"]}
        )

    empty_manifest = tmp_path / "empty.toml"
    empty_manifest.write_text("[package]\nname = \"fuzz\"\n", encoding="utf-8")
    with pytest.raises(AssertionError, match="missing or empty.*bin.*section"):
        _fuzz_manifest_bin_targets(empty_manifest)

    malformed_manifest = tmp_path / "malformed.toml"
    malformed_manifest.write_text("[[bin]]\nname = ", encoding="utf-8")
    with pytest.raises(AssertionError, match="does not parse"):
        _fuzz_manifest_bin_targets(malformed_manifest)

    duplicate_manifest = write_manifest(["decode_utf8", "decode_utf8"])
    with pytest.raises(AssertionError, match="duplicate.*bin.*name.*'decode_utf8'"):
        _fuzz_manifest_bin_targets(duplicate_manifest)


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


def _assert_publish_jobs_gated_on_version_lockstep(
    jobs: Mapping[str, Mapping[str, Any]], *, context: str
) -> None:
    """Require every ``publish*`` job to wait on a ``version-lockstep`` gate
    that can itself fail.

    Publishes are the irreversible steps of the release workflow (PyPI, npm,
    crates.io all reject a version once shipped), so a publish lane that can
    start before the lockstep gate fails is a defect the guard must name.
    A gate job with a condition or ``continue-on-error`` reports success
    while its check fails, un-gating every lane at once, so it fails closed
    here too.
    """
    publish_job_ids = sorted(job_id for job_id in jobs if job_id.startswith("publish"))
    assert publish_job_ids, f"{context}: no publish jobs found to gate"
    assert "version-lockstep" in jobs, (
        f"{context}: version-lockstep gate job is missing; publish 'needs' would dangle"
    )
    gate = jobs["version-lockstep"]
    assert "if" not in gate and "continue-on-error" not in gate, (
        f"{context}:version-lockstep must fail closed; a job condition or "
        "continue-on-error could report success while the lockstep check fails, "
        "letting every publish lane run past a failed gate"
    )
    verification_steps = [
        step
        for step in job_steps(gate, context=f"{context}:version-lockstep")
        if isinstance(step.get("run"), str)
        and any(
            line.strip() == "make check-version"
            for line in uncommented_lines(step["run"]).splitlines()
        )
    ]
    assert len(verification_steps) == 1, (
        f"{context}:version-lockstep must run 'make check-version' exactly once; "
        "without that check the gate succeeds without validating any release version"
    )
    verification_step = verification_steps[0]
    assert "if" not in verification_step and "continue-on-error" not in verification_step, (
        f"{context}:version-lockstep check must fail closed; a step condition could "
        "skip it and continue-on-error could hide its failure"
    )
    for job_id in publish_job_ids:
        needs = job_needs(jobs[job_id], context=f"{context}:{job_id}")
        assert "version-lockstep" in needs, (
            f"{context}:{job_id}: publish job is not gated on version-lockstep "
            f"(needs: {needs!r}); an irreversible publish could start before the gate fails"
        )
        assert "if" not in jobs[job_id], (
            f"{context}:{job_id}: publish job must not declare 'if'; "
            "a status condition could run it after version-lockstep fails"
        )


def test_every_publish_job_gates_on_version_lockstep() -> None:
    jobs = load_workflow_jobs(_PUBLISH_WORKFLOW)
    publish_lanes = {"publish", "publish-documents", "publish-npm", "publish-crate"}
    missing = publish_lanes - set(jobs)
    assert not missing, (
        f"{_PUBLISH_WORKFLOW.name} is missing publish job(s) {sorted(missing)}; "
        "the gate guard no longer covers every registry lane"
    )
    _assert_publish_jobs_gated_on_version_lockstep(jobs, context=_PUBLISH_WORKFLOW.name)


def test_publish_workflow_keeps_wheel_builds_parallel_behind_the_lockstep_gate() -> None:
    jobs = load_workflow_jobs(_PUBLISH_WORKFLOW)
    for job_id in ("wheels-linux", "sdist", "wheels-linux-documents"):
        assert job_needs(jobs[job_id], context=f"{_PUBLISH_WORKFLOW.name}:{job_id}") == [], (
            f"{_PUBLISH_WORKFLOW.name}:{job_id} must start immediately: the wheel "
            "build legs are meant to run in parallel"
        )
    assert job_needs(jobs["wheels-other"], context=f"{_PUBLISH_WORKFLOW.name}:wheels-other") == [
        "wheels-linux"
    ]
    assert job_needs(
        jobs["wheels-other-documents"], context=f"{_PUBLISH_WORKFLOW.name}:wheels-other-documents"
    ) == ["wheels-linux-documents"]
    lockstep_needs = job_needs(
        jobs["version-lockstep"], context=f"{_PUBLISH_WORKFLOW.name}:version-lockstep"
    )
    assert set(lockstep_needs) == {
        "wheels-linux",
        "wheels-other",
        "sdist",
        "wheels-linux-documents",
        "wheels-other-documents",
    }, (
        f"{_PUBLISH_WORKFLOW.name}:version-lockstep must wait on every wheel build leg "
        f"so no publish starts until every build succeeded, got {sorted(lockstep_needs)}"
    )


def test_ungated_publish_job_fails_the_version_lockstep_guard(tmp_path: Path) -> None:
    workflow = tmp_path / "publish.yml"
    workflow.write_text(
        "jobs:\n"
        "  version-lockstep:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: make check-version\n"
        "  publish:\n"
        "    needs: version-lockstep\n"
        "  publish-crate:\n"
        "    runs-on: ubuntu-latest\n",
        encoding="utf-8",
    )
    with pytest.raises(AssertionError, match="publish-crate.*not gated on version-lockstep"):
        _assert_publish_jobs_gated_on_version_lockstep(
            load_workflow_jobs(workflow), context=workflow.name
        )


@pytest.mark.parametrize(
    "gate_override",
    ["if: always()", "continue-on-error: true"],
    ids=["if-always", "continue-on-error"],
)
def test_weakened_version_lockstep_gate_fails_the_guard(
    tmp_path: Path, gate_override: str
) -> None:
    workflow = tmp_path / "publish.yml"
    workflow.write_text(
        "jobs:\n"
        "  version-lockstep:\n"
        f"    {gate_override}\n"
        "    runs-on: ubuntu-latest\n"
        "  publish-crate:\n"
        "    needs: [version-lockstep]\n"
        "    runs-on: ubuntu-latest\n",
        encoding="utf-8",
    )
    with pytest.raises(AssertionError, match="version-lockstep.*must fail closed"):
        _assert_publish_jobs_gated_on_version_lockstep(
            load_workflow_jobs(workflow), context=workflow.name
        )


@pytest.mark.parametrize(
    "verification_step",
    [
        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n",
        "      - run: make check-version\n        continue-on-error: true\n",
        "      - run: make check-version\n        if: false\n",
    ],
    ids=["check-missing", "check-continues-on-error", "check-skipped"],
)
def test_version_lockstep_gate_executes_a_fail_closed_check(
    tmp_path: Path, verification_step: str
) -> None:
    workflow = tmp_path / "publish.yml"
    workflow.write_text(
        "jobs:\n"
        "  version-lockstep:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"{verification_step}"
        "  publish-crate:\n"
        "    needs: [version-lockstep]\n"
        "    runs-on: ubuntu-latest\n",
        encoding="utf-8",
    )

    with pytest.raises(AssertionError, match="version-lockstep.*check"):
        _assert_publish_jobs_gated_on_version_lockstep(
            load_workflow_jobs(workflow), context=workflow.name
        )


def test_conditional_publish_job_cannot_bypass_version_lockstep(tmp_path: Path) -> None:
    workflow = tmp_path / "publish.yml"
    workflow.write_text(
        "jobs:\n"
        "  version-lockstep:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: make check-version\n"
        "  publish-crate:\n"
        "    needs: [version-lockstep]\n"
        "    if: always()\n"
        "    runs-on: ubuntu-latest\n",
        encoding="utf-8",
    )

    with pytest.raises(AssertionError, match="publish-crate.*must not declare 'if'"):
        _assert_publish_jobs_gated_on_version_lockstep(
            load_workflow_jobs(workflow), context=workflow.name
        )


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


def _python_version_matrix_jobs(workflow: Path) -> set[str]:
    matrix_jobs: set[str] = set()
    for job_name, job in load_workflow_jobs(workflow).items():
        strategy = job.get("strategy")
        if not isinstance(strategy, dict):
            continue
        matrix = strategy.get("matrix")
        if isinstance(matrix, dict) and "python-version" in matrix:
            matrix_jobs.add(job_name)
    return matrix_jobs


def test_setup_uv_python_version_jobs_pin_matching_uv_python() -> None:
    """With a repo-root ``.python-version`` committed, ``uv`` gives that file
    precedence over ``PATH``. Every workflow job that passes ``python-version:``
    to ``astral-sh/setup-uv`` must also set job-level ``UV_PYTHON`` to the same
    version/expression so matrix legs and pinned jobs are never silently
    overridden to the local developer pin."""

    assert (_REPO / ".python-version").is_file()
    checked: dict[str, list[str]] = {}
    matrix_jobs: dict[str, set[str]] = {}
    for workflow in workflow_paths(_REPO / ".github/workflows"):
        jobs = _assert_setup_uv_jobs_pin_uv_python(workflow)
        if jobs:
            checked[workflow.name] = jobs
        py_matrix = _python_version_matrix_jobs(workflow)
        if py_matrix:
            matrix_jobs[workflow.name] = py_matrix

    assert checked, "expected at least one setup-uv job with python-version"
    assert matrix_jobs, "expected at least one python-version matrix job"
    for workflow_name, expected_jobs in matrix_jobs.items():
        missing = expected_jobs - set(checked.get(workflow_name, ()))
        assert not missing, (
            f"{workflow_name}: python-version matrix job(s) {sorted(missing)} "
            "were not verified for matching UV_PYTHON pins"
        )


def test_job_needs_rejects_an_empty_scalar() -> None:
    with pytest.raises(AssertionError, match="'needs' must not be empty"):
        job_needs({"needs": ""}, context="ci.yml:test")


def test_setup_uv_guard_and_workflow_loader_fail_closed(tmp_path: Path) -> None:
    missing_env = tmp_path / "missing_env.yml"
    missing_env.write_text(
        "jobs:\n"
        "  test:\n"
        "    steps:\n"
        "      - uses: astral-sh/setup-uv@v1\n"
        "        with:\n"
        '          python-version: "3.14"\n',
        encoding="utf-8",
    )
    with pytest.raises(AssertionError, match="without job-level UV_PYTHON"):
        _assert_setup_uv_jobs_pin_uv_python(missing_env)

    mismatched_env = tmp_path / "mismatched_env.yml"
    mismatched_env.write_text(
        "jobs:\n"
        "  test:\n"
        "    env:\n"
        '      UV_PYTHON: "3.12"\n'
        "    steps:\n"
        "      - uses: astral-sh/setup-uv@v1\n"
        "        with:\n"
        '          python-version: "3.14"\n',
        encoding="utf-8",
    )
    with pytest.raises(AssertionError, match="UV_PYTHON='3.12' != setup-uv python-version='3.14'"):
        _assert_setup_uv_jobs_pin_uv_python(mismatched_env)

    malformed = tmp_path / "malformed.yml"
    malformed.write_text("jobs: []\n", encoding="utf-8")
    with pytest.raises(AssertionError, match="'jobs' must be a non-empty mapping"):
        load_workflow_jobs(malformed)

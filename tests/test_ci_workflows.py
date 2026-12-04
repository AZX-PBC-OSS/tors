"""Executable checks for CI workflow scripts and release security invariants."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

_REPO = Path(__file__).resolve().parent.parent
_CI_WORKFLOW = _REPO / ".github/workflows/ci.yml"
_PUBLISH_WORKFLOW = _REPO / ".github/workflows/publish.yml"
_RELEASE_LOCK_SYNC_WORKFLOW = _REPO / ".github/workflows/release-lock-sync.yml"


def _uncommented(block: str) -> str:
    """Return active (non-comment) lines of a YAML block or script."""
    return "\n".join(line for line in block.splitlines() if not line.lstrip().startswith("#"))


def _assert_sha_pinned(block: str) -> None:
    """Assert every `uses:` action reference in `block` is pinned to a 40-char commit SHA."""
    actions = re.findall(r"^\s*(?:-\s*)?uses:\s*(\S+)", block, re.MULTILINE)
    assert actions, "expected at least one `uses:` action reference"
    assert all(re.search(r"@[0-9a-f]{40}$", action) for action in actions), actions


def _assert_ordered(block: str, commands: tuple[str, ...]) -> None:
    """Assert `commands` appear in `block` in the declared order."""
    positions = [block.index(cmd) for cmd in commands]
    assert positions == sorted(positions), f"commands out of order: {commands}"


def _job_block(workflow_path: Path, name: str) -> str:
    """Return a top-level job block from a GitHub Actions workflow without PyYAML."""

    workflow = workflow_path.read_text(encoding="utf-8")
    jobs = workflow.split("\njobs:\n", 1)[1]
    blocks = re.split(r"(?m)^  (?=[a-z][a-z0-9-]*:)", jobs)
    matches = [block for block in blocks if block.startswith(f"{name}:")]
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


def test_ci_wasm_lane_gates_build_tests_and_declared_node_floor() -> None:
    lint = _uncommented(_job_block(_CI_WORKFLOW, "lint"))
    wasm = _uncommented(_job_block(_CI_WORKFLOW, "wasm-node"))

    assert "cargo fmt --check --manifest-path tors-wasm/Cargo.toml" in lint
    assert (
        "cargo clippy --locked --all-targets --manifest-path tors-wasm/Cargo.toml -- -D warnings"
        in lint
    )
    assert re.search(r"^\s+manifest-path:\s*tors-wasm/Cargo\.toml\s*$", lint, re.MULTILINE)

    assert re.search(r"^\s+needs:\s*\[lint\]\s*$", wasm, re.MULTILINE)
    assert re.search(r"^\s+targets:\s*wasm32-unknown-unknown\s*$", wasm, re.MULTILINE)
    _assert_sha_pinned(wasm)
    _assert_ordered(
        wasm,
        (
            "cargo test --locked --manifest-path tors-wasm/Cargo.toml",
            "wasm-pack build tors-wasm --target nodejs --out-dir js/pkg --release",
            "run: npm ci",
            "run: npm run check",
            "run: npm run build",
            "run: npm test",
        ),
    )

    package = json.loads((_REPO / "tors-wasm/js/package.json").read_text(encoding="utf-8"))
    floor = re.match(r">=\s*(\d+)", package["engines"]["node"])
    assert floor is not None
    floor_pos = wasm.find(f'node-version: "{floor.group(1)}"')
    assert floor_pos != -1, f"wasm-node does not test declared Node floor {floor.group(1)}"
    assert wasm.rfind("npm test") > floor_pos


def test_publish_workflow_uses_single_lockstep_gate_and_oidc_npm_lane() -> None:
    lockstep = _uncommented(_job_block(_PUBLISH_WORKFLOW, "version-lockstep"))
    assert re.search(r"^\s+run:\s*make check-version\s*$", lockstep, re.MULTILINE)

    active = _uncommented(_job_block(_PUBLISH_WORKFLOW, "publish-npm"))
    assert re.search(r"^\s+environment:\s*npm\s*$", active, re.MULTILINE)
    assert re.search(r"^\s+needs:\s*\[version-lockstep\]", active, re.MULTILINE)
    assert re.search(r"^\s+id-token:\s*write\b", active, re.MULTILINE)
    assert "secrets." not in active
    assert "NODE_AUTH_TOKEN" not in active
    assert 'registry-url: "https://registry.npmjs.org"' in active
    assert re.search(r"^\s+package-manager-cache:\s*false\s*$", active, re.MULTILINE)
    assert "Swatinem/rust-cache" not in active
    assert "actions/cache" not in active
    assert re.search(r"^\s+cache:", active, re.MULTILINE) is None

    _assert_sha_pinned(active)
    _assert_ordered(
        active,
        (
            "wasm-pack build tors-wasm --target nodejs --out-dir js/pkg --release",
            "run: npm ci",
            "run: npm run check",
            "run: npm run build",
            "run: npm test",
            "- name: Publish",
        ),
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


def _makefile_fuzz_targets() -> list[str]:
    for line in (_REPO / "Makefile").read_text(encoding="utf-8").splitlines():
        if line.startswith("FUZZ_TARGETS :="):
            return line.split(":=", 1)[1].split()
    raise AssertionError("the Makefile no longer declares FUZZ_TARGETS")


def _workflow_fuzz_loop(path: Path) -> list[str]:
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("for t in ") and stripped.endswith("; do"):
            return stripped[len("for t in ") : -len("; do")].split()
    raise AssertionError(f"{path} no longer runs a fuzz loop")


def _fuzz_manifest_bins() -> list[str]:
    manifest = (_REPO / "fuzz" / "Cargo.toml").read_text(encoding="utf-8")
    names = []
    for block in manifest.split("[[bin]]")[1:]:
        match = re.search(r'^name = "([^"]+)"$', block.split("[[", 1)[0], re.MULTILINE)
        if match is None:
            raise AssertionError(f"a [[bin]] block carries no name: {block[:80]!r}")
        names.append(match.group(1))
    return names


def test_the_fuzz_target_lists_stay_in_lockstep() -> None:
    """Makefile FUZZ_TARGETS, ci.yml, fuzz.yml, and fuzz/Cargo.toml stay in lockstep."""
    makefile = _makefile_fuzz_targets()
    ci = _workflow_fuzz_loop(_REPO / ".github" / "workflows" / "ci.yml")
    weekly = _workflow_fuzz_loop(_REPO / ".github" / "workflows" / "fuzz.yml")
    manifest = _fuzz_manifest_bins()

    assert makefile == ci, f"Makefile FUZZ_TARGETS and ci.yml diverged: {makefile} vs {ci}"
    assert makefile == weekly, (
        f"Makefile FUZZ_TARGETS and fuzz.yml diverged: {makefile} vs {weekly}"
    )
    # Both PDF-bearing harnesses stay built in fuzz/Cargo.toml as repro
    # targets and join the run lists once upstream pdf_oxide caps recursion.
    assert sorted(set(manifest) - set(makefile)) == [
        "documents_inspect",
        "documents_markdown",
    ]
    assert sorted(set(makefile) - set(manifest)) == []

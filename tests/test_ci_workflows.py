"""Executable checks for failure propagation in CI workflow scripts."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

_REPO = Path(__file__).resolve().parent.parent


def _ci_job(name: str) -> str:
    """The ci.yml job block, from its key to the next job key."""

    workflow = (_REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    jobs = workflow.split("\njobs:\n", 1)[1]
    blocks = re.split(r"(?m)^  (?=[a-z][a-z0-9-]*:)", jobs)
    matches = [block for block in blocks if block.startswith(f"{name}:")]
    assert len(matches) == 1, f"ci.yml no longer has exactly one {name} job"
    return matches[0]


def _lean_graph_script() -> str:
    """Load the workflow's actual run block without adding a YAML dependency."""

    workflow = (_REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    step = workflow.split("      - name: Lean graph stays WASM-clean\n", 1)[1]
    run = step.split("        run: |\n", 1)[1]
    script: list[str] = []
    for line in run.splitlines(keepends=True):
        if not line.startswith("          "):
            break
        script.append(line[10:])
    return "".join(script)


def _run_lean_graph_script(tmp_path: Path, tree: str) -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True)
    cargo = bin_dir / "cargo"
    cargo.write_text("#!/bin/sh\nprintf '%s\\n' \"$TORS_TEST_TREE\"\n", encoding="utf-8")
    cargo.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
    env["TORS_TEST_TREE"] = tree
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-o", "pipefail", "-c", _lean_graph_script()],
        cwd=_REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )


def test_lean_graph_step_rejects_a_forbidden_crate(tmp_path: Path) -> None:
    clean = _run_lean_graph_script(tmp_path / "clean", "memchr v2.8.3")
    assert clean.returncode == 0, clean.stderr

    forbidden = _run_lean_graph_script(tmp_path / "forbidden", "pyo3 v0.30.1")
    assert forbidden.returncode != 0, (
        "the forbidden-crate grep failed, but the following clean clock grep "
        "masked it and the workflow step exited zero"
    )


def test_the_ci_wasm_lane_covers_every_tors_wasm_gate() -> None:
    """tors-wasm is gated in CI, not merely buildable locally.

    The `lint` job carries the source gates every other crate gets (fmt, clippy
    and cargo-deny through the crate's own standalone manifest), and
    `wasm-node` carries the lane `make wasm-test` reproduces: host cargo test,
    the release wasm-pack build, then the npm package's check/build/test over
    the bundled artifact. A step dropped or renamed here leaves the module
    ungated while the workflow still goes green.
    """
    lint = _ci_job("lint")
    wasm = _ci_job("wasm-node")

    assert "run: cargo fmt --check --manifest-path tors-wasm/Cargo.toml" in lint
    assert (
        "run: cargo clippy --locked --all-targets --manifest-path tors-wasm/Cargo.toml"
        " -- -D warnings" in lint
    )
    # The cargo-deny action takes the manifest as an input, not a run command.
    assert "manifest-path: tors-wasm/Cargo.toml" in lint

    assert "runs-on: ubuntu-latest" in wasm
    assert "needs: [lint]" in wasm
    assert re.search(r"^\s+timeout-minutes: \d+$", wasm, re.MULTILINE)
    assert re.search(r'^\s+node-version: "24"$', wasm, re.MULTILINE)
    assert "targets: wasm32-unknown-unknown" in wasm
    assert "run: cargo install wasm-pack --locked" in wasm
    actions = re.findall(r"^\s+uses: (\S+)", wasm, re.MULTILINE)
    assert actions
    assert all(re.search(r"@[0-9a-f]{40}$", action) for action in actions)

    commands = (
        "cargo test --locked --manifest-path tors-wasm/Cargo.toml",
        "wasm-pack build tors-wasm --target nodejs --out-dir js/pkg --release",
        "run: npm ci",
        "run: npm run check",
        "run: npm run build",
        "run: npm test",
    )
    positions = [wasm.index(command) for command in commands]
    assert positions == sorted(positions), (
        "the wasm-node steps are missing or out of order (the build must precede "
        "npm test, whose size-budget cell measures the bundled artifact)"
    )
    for command in commands[2:]:
        assert f"working-directory: tors-wasm/js\n        {command}" in wasm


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
    import re

    manifest = (_REPO / "fuzz" / "Cargo.toml").read_text(encoding="utf-8")
    names = []
    for block in manifest.split("[[bin]]")[1:]:
        match = re.search(r'^name = "([^"]+)"$', block.split("[[", 1)[0], re.MULTILINE)
        if match is None:
            raise AssertionError(f"a [[bin]] block carries no name: {block[:80]!r}")
        names.append(match.group(1))
    return names


def test_the_fuzz_target_lists_stay_in_lockstep() -> None:
    """The four spellings of the fuzz target list -- `Makefile`'s
    `FUZZ_TARGETS`, the loops in `ci.yml` and `fuzz.yml`, and
    `fuzz/Cargo.toml`'s `[[bin]]` targets -- are one list written four
    times, and they have drifted before (nine committed targets ran nowhere
    for months; three were Makefile-only). A target that exists but runs in
    no loop is a regression net nobody pulls, and a loop naming a target the
    manifest does not build fails only when the nightly job happens to reach
    it. Asserted as exact list equality: the documented contract is that
    they are the SAME list, so an order divergence is drift too."""
    makefile = _makefile_fuzz_targets()
    ci = _workflow_fuzz_loop(_REPO / ".github" / "workflows" / "ci.yml")
    weekly = _workflow_fuzz_loop(_REPO / ".github" / "workflows" / "fuzz.yml")
    manifest = _fuzz_manifest_bins()

    assert makefile == ci, (
        "Makefile FUZZ_TARGETS and ci.yml's fuzz loop " f"diverged: {makefile} vs {ci}"
    )
    assert makefile == weekly, (
        "Makefile FUZZ_TARGETS and fuzz.yml's weekly loop diverged: " f"{makefile} vs {weekly}"
    )
    # One recorded exception: the manifest builds a target the run lists
    # deliberately exclude (it SIGSEGVs on pdf_oxide's uncapped parser; the
    # Makefile's FUZZ_TARGETS comment carries the repro). The exclusion is
    # exactly one name, so a second target that silently runs nowhere fails.
    assert sorted(set(manifest) - set(makefile)) == ["documents_markdown"], (
        "a manifest target is missing from the run lists: "
        f"{sorted(set(manifest) - set(makefile))}"
    )
    assert sorted(set(makefile) - set(manifest)) == [], (
        "a run-list target is missing from fuzz/Cargo.toml: "
        f"{sorted(set(makefile) - set(manifest))}"
    )

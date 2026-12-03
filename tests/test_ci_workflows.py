"""Executable checks for failure propagation in CI workflow scripts."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

_REPO = Path(__file__).resolve().parent.parent
_CI_WORKFLOW = _REPO / ".github/workflows/ci.yml"
_PUBLISH_WORKFLOW = _REPO / ".github/workflows/publish.yml"


def _job_block(workflow_path: Path, name: str) -> str:
    """A workflow's job block, from its key to the next job key."""

    workflow = workflow_path.read_text(encoding="utf-8")
    jobs = workflow.split("\njobs:\n", 1)[1]
    blocks = re.split(r"(?m)^  (?=[a-z][a-z0-9-]*:)", jobs)
    matches = [block for block in blocks if block.startswith(f"{name}:")]
    assert len(matches) == 1, f"{workflow_path.name} no longer has exactly one {name} job"
    return matches[0]


def _ci_job(name: str) -> str:
    """The ci.yml job block, from its key to the next job key."""

    return _job_block(_CI_WORKFLOW, name)


def _publish_job(name: str) -> str:
    """The publish.yml job block, from its key to the next job key."""

    return _job_block(_PUBLISH_WORKFLOW, name)


def _step_script(job: str, step_name: str) -> str:
    """A named step's `run: |` block, dedented, without adding a YAML dependency."""

    step = job.split(f"      - name: {step_name}\n", 1)[1]
    run = step.split("        run: |\n", 1)[1]
    script: list[str] = []
    for line in run.splitlines(keepends=True):
        if not line.startswith("          "):
            break
        script.append(line[10:])
    return "".join(script)


def _lean_graph_script() -> str:
    return _step_script(_ci_job("lint"), "Lean graph stays WASM-clean")


def _run_lean_graph_script(
    tmp_path: Path, tree: str, wasm_tree: str | None = None
) -> subprocess.CompletedProcess[str]:
    """Run the step with a fake `cargo tree` answering per manifest."""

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


def test_lean_graph_step_name_checks_the_tors_wasm_manifest(tmp_path: Path) -> None:
    """tors-wasm ships from its own manifest, so its graph needs its own grep.

    The crate is deliberately not a cargo workspace member (a workspace build
    would unify the root's `full`/`extension-module` features into it), and
    `deny.toml`'s `[bans]` carries no crate deny-list to name-check it, so the
    root-graph grep is the only other place this contract could be measured --
    and it cannot see a graph it does not resolve. A forbidden crate that still
    compiles for wasm32 would otherwise pass every gate.
    """
    wasm_forbidden = _run_lean_graph_script(
        tmp_path / "wasm-forbidden", "memchr v2.8.3", wasm_tree="regex v1.11.1"
    )
    assert wasm_forbidden.returncode != 0, (
        "a forbidden crate in tors-wasm's own normal graph passed the lean-graph "
        "step: the check only measures the root manifest"
    )


def test_make_lint_checks_the_tors_wasm_normal_graph() -> None:
    """The local aggregate gate carries the same standalone-graph check as CI."""

    done = subprocess.run(
        ["make", "--no-print-directory", "-n", "lint"],
        cwd=_REPO,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    command = next(
        (
            line
            for line in done.stdout.splitlines()
            if "tors-wasm/Cargo.toml" in line and "cargo tree" in line
        ),
        None,
    )
    assert command is not None, "make lint does not resolve tors-wasm's own normal graph"
    assert "-e normal" in command
    assert "grep -Eq" in command and "regex" in command, (
        "make lint resolves the graph but does not apply the forbidden-crate check"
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


def test_the_ci_wasm_lane_tests_the_declared_node_floor() -> None:
    """`engines.node` is a promise the lane has to prove, not prose.

    A language feature newer than the declared floor (explicit resource
    management's `using` is Node 24+) leaves the shipped tests and the
    documented examples unparseable on the runtime `engines.node` names, while
    a lane that runs only the newest Node stays green. The floor rerun must
    come after the build, because the suite imports the bundled `dist/`.
    """
    wasm = _ci_job("wasm-node")
    package = json.loads(
        (_REPO / "tors-wasm/js/package.json").read_text(encoding="utf-8")
    )
    floor = re.match(r">=\s*(\d+)", package["engines"]["node"])
    assert floor is not None, (
        f"engines.node is no longer a floor range: {package['engines']['node']!r}"
    )

    floor_step = wasm.find(f'node-version: "{floor.group(1)}"')
    assert floor_step != -1, (
        f"the wasm-node lane never installs Node {floor.group(1)}, the floor "
        f"engines.node declares ({package['engines']['node']})"
    )
    assert wasm.rfind("run: npm test") > floor_step, (
        "the declared Node floor is installed after the lane's last test run, "
        "so no test executes on the runtime the manifest promises"
    )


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


def test_the_publish_gate_asserts_every_released_manifest_version() -> None:
    """One tag, one version, on every registry -- the npm surfaces included.

    `make check-version` is the PR-time gate over the same set; the publish
    job is the last place a surface the release PR missed can still be caught
    before an artifact reaches a registry. Pinned as the comparison lines, not
    as path substrings: each line names the base version and the one surface it
    must equal, so a dropped surface loses its own line (`tors-wasm/js/package.json`
    is a substring of the lockfile path, and `pyproject.toml` of the payload's).
    """
    script = _step_script(
        _publish_job("version-lockstep"), "Assert version lockstep with base tors"
    )

    assert 'base="$(sed' in script, "the base version is no longer read on its own"
    for comparison in (
        'test "$base" = "$payload"',
        'test "$base" = "$wasm_crate"',
        'test "$base" = "$wasm_js"',
        'test "$base" = "$wasm_ts"',
        'test "$base" = "$npm_lock"',
        'test "$base" = "$npm_lock_pkg"',
        'test "$pin" = "${base%.*}"',
        'test "$pyo3_root" = "$pyo3_payload"',
    ):
        assert comparison in script, f"the publish lockstep gate dropped {comparison!r}"
    for surface in (
        "tors-wasm/Cargo.toml",
        "tors-wasm/js/package.json",
        "tors-wasm/js/src/constants.ts",
        "tors-wasm/js/package-lock.json",
    ):
        assert surface in script, f"the publish lockstep gate no longer reads {surface}"


def test_the_publish_workflow_carries_the_npm_lane() -> None:
    """`npm install @azx-pbc/tors` in the docs needs a job that makes it true.

    The lane's contract: Trusted Publishing (`environment: npm` plus
    `id-token: write`, no stored token), an uncached clean build of the exact
    tree about to be offered, the package's own suite over it, and a pinned
    `setup-node` with the public registry and no package-manager cache. A step
    dropped, reordered, or unpinned here ships an untested or unreviewed
    tarball while the workflow still goes green.
    """
    job = _publish_job("publish-npm")

    assert re.search(r"^\s+environment: npm$", job, re.MULTILINE)
    assert re.search(r"^\s+needs: \[version-lockstep\]$", job, re.MULTILINE)
    assert re.search(r"^\s+contents: read$", job, re.MULTILINE)
    assert re.search(r"^\s+id-token: write", job, re.MULTILINE)
    assert "secrets." not in job, "Trusted Publishing must not fall back to a stored secret"
    assert "NODE_AUTH_TOKEN" not in job, "the OIDC-only lane must not configure a static npm token"
    assert re.search(r"^\s+timeout-minutes: \d+$", job, re.MULTILINE)
    assert 'registry-url: "https://registry.npmjs.org"' in job
    assert re.search(r"^\s+package-manager-cache: false$", job, re.MULTILINE)
    assert "targets: wasm32-unknown-unknown" in job
    assert "run: cargo install wasm-pack --locked" in job
    # `matching ci.yml` is the contract: the lane that gates and the lane that
    # publishes must run the same Node and the same pinned action, or the
    # artifact offered is not the one CI proved.
    wasm = _ci_job("wasm-node")
    ci_node = re.search(r'^\s+node-version: "(\d+)"$', wasm, re.MULTILINE)
    publish_node = re.search(r'^\s+node-version: "(\d+)"$', job, re.MULTILINE)
    assert ci_node and publish_node, "a lane lost its node-version pin"
    assert publish_node.group(1) == ci_node.group(1), (
        f"publish-npm runs Node {publish_node.group(1)} while the wasm-node lane "
        f"gates Node {ci_node.group(1)}"
    )
    ci_setup = re.search(r"^\s+uses: (actions/setup-node@\S+)", wasm, re.MULTILINE)
    publish_setup = re.search(r"^\s+uses: (actions/setup-node@\S+)", job, re.MULTILINE)
    assert ci_setup and publish_setup
    assert publish_setup.group(1) == ci_setup.group(1), (
        "publish-npm's setup-node pin drifted from the ci.yml wasm lane's"
    )
    # No cache restoration: this job holds `id-token: write` and emits the
    # provenance attestation, so the module and its tooling must come from clean
    # sources. Asserted by the action/input a cache would arrive through, not by
    # the word "cache", which the prose above legitimately uses.
    assert "Swatinem/rust-cache" not in job
    assert "actions/cache" not in job
    assert "cache-dependency-path" not in job
    assert re.search(r"^\s+cache:", job, re.MULTILINE) is None

    actions = re.findall(r"^\s+uses: (\S+)", job, re.MULTILINE)
    assert actions
    assert all(re.search(r"@[0-9a-f]{40}$", action) for action in actions)

    commands = (
        "wasm-pack build tors-wasm --target nodejs --out-dir js/pkg --release",
        "run: npm ci",
        "run: npm run check",
        "run: npm run build",
        "run: npm test",
        "      - name: Publish",
    )
    positions = [job.index(command) for command in commands]
    assert positions == sorted(positions), (
        "the publish-npm steps are missing or out of order (the build must precede "
        "npm test, whose size-budget and packaging cells read the bundled artifact, "
        "and both must precede the publish)"
    )


def _run_npm_publish_script(
    tmp_path: Path, view_status: int
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Run the lane's publish script against a fake `npm`, logging its calls."""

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
    result = subprocess.run(
        [
            "bash",
            "--noprofile",
            "--norc",
            "-o",
            "pipefail",
            "-c",
            _step_script(_publish_job("publish-npm"), "Publish"),
        ],
        cwd=_REPO / "tors-wasm" / "js",
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result, log.read_text(encoding="utf-8").splitlines() if log.exists() else []


def test_the_npm_publish_step_is_idempotent_and_pins_the_publish_flags(
    tmp_path: Path,
) -> None:
    """A re-dispatch of an already-published version must go green.

    npm rejects version reuse, so the lane probes the registry first and exits
    green on a hit -- the same gate the crates.io leg runs. The probe must name
    the manifest's own name@version, or it answers about a different package;
    the publish call must carry the flags that keep the release build clean and
    the attestation attached.
    """
    manifest = json.loads(
        (_REPO / "tors-wasm" / "js" / "package.json").read_text(encoding="utf-8")
    )

    published, calls = _run_npm_publish_script(tmp_path / "published", view_status=0)
    assert published.returncode == 0, published.stderr
    assert "already on npm" in published.stdout
    assert calls == [f"view {manifest['name']}@{manifest['version']} version"], (
        "an already-published version still reached `npm publish`, or the probe "
        f"asked about the wrong package: {calls}"
    )

    unpublished, calls = _run_npm_publish_script(tmp_path / "unpublished", view_status=1)
    assert unpublished.returncode == 0, unpublished.stderr
    assert calls == [
        f"view {manifest['name']}@{manifest['version']} version",
        "publish . --ignore-scripts --provenance --access public",
    ], f"the publish call lost a flag or the probe: {calls}"

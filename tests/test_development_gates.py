"""The development and release gates must reject the drift they claim to catch.

These tests drive the real Makefile against isolated copies of its inputs and
inspect the CI job that contributors rely on to run the same release check.
No repository file is mutated and no compiler or network access is needed.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
VERSION_INPUTS = (
    "pyproject.toml",
    "Cargo.toml",
    "Cargo.lock",
    "tors-documents/pyproject.toml",
    "tors-documents/Cargo.toml",
    "tors-documents/Cargo.lock",
    "tors-wasm/Cargo.toml",
    "tors-wasm/js/package.json",
    "tors-wasm/js/package-lock.json",
    "tors-wasm/js/src/constants.ts",
    ".release-please-manifest.json",
)


def _capture(pattern: str, relative: str) -> str:
    match = re.search(pattern, (REPO / relative).read_text(encoding="utf-8"), re.MULTILINE)
    assert match is not None
    return match.group(1)


BASE_VERSION = _capture(r'^version = "([^"]+)"$', "pyproject.toml")
DRIFT_VERSION = "0.0.0" if BASE_VERSION != "0.0.0" else "0.0.1"
BASE_PIN = BASE_VERSION.rsplit(".", 1)[0]
DRIFT_PIN = "0.0" if BASE_PIN != "0.0" else "0.1"
PYO3_VERSION = _capture(r'^name = "pyo3"\nversion = "([^"]+)"$', "Cargo.lock")
DRIFT_PYO3 = "0.0.0" if PYO3_VERSION != "0.0.0" else "0.0.1"


def _version_workspace(tmp_path: Path) -> Path:
    for relative in ("Makefile", *VERSION_INPUTS):
        destination = tmp_path / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / relative, destination)
    # Cargo validates target existence even for `metadata --no-deps`.
    for relative in ("src/lib.rs", "tors-wasm/src/lib.rs"):
        destination = tmp_path / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text("", encoding="utf-8")
    return tmp_path


def _replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1, (path, old)
    path.write_text(text.replace(old, new), encoding="utf-8")


def _check_version(workspace: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [shutil.which("make") or "make", "--no-print-directory", "check-version"],
        cwd=workspace,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def test_check_version_passes_on_the_unmodified_tree() -> None:
    """Failure-only assertions cannot tell a working gate from one that always fails.

    The drift cases assert a non-zero exit plus the offending path in stderr, and
    the target's own "input missing or unparseable" message echoes the value of
    every input it reads (the two lockfiles by their pyo3 entry, not by path), so
    a gate whose extraction spells broke and now rejects every tree would satisfy
    them all. This is the case that pins the green path.
    """
    done = _check_version(REPO)

    assert done.returncode == 0, done.stderr
    assert "version lockstep ok" in done.stdout


@pytest.mark.parametrize(
    ("relative", "old", "new"),
    [
        ("pyproject.toml", f'version = "{BASE_VERSION}"', f'version = "{DRIFT_VERSION}"'),
        ("Cargo.toml", f'version = "{BASE_VERSION}"', f'version = "{DRIFT_VERSION}"'),
        (
            "tors-documents/pyproject.toml",
            f'version = "{BASE_VERSION}"',
            f'version = "{DRIFT_VERSION}"',
        ),
        (
            "tors-documents/Cargo.toml",
            f'version = "{BASE_VERSION}"',
            f'version = "{DRIFT_VERSION}"',
        ),
        (
            "tors-wasm/Cargo.toml",
            f'version = "{BASE_VERSION}"',
            f'version = "{DRIFT_VERSION}"',
        ),
        (
            "tors-wasm/js/package.json",
            f'\n  "version": "{BASE_VERSION}",',
            f'\n  "version": "{DRIFT_VERSION}",',
        ),
        # The npm lock carries the package version twice, and both fields are
        # asserted: a check reading only the top-level one would let the other
        # drift. The indentation is what tells them apart, the top-level field
        # sitting at two spaces and the packages[""] entry's at six.
        (
            "tors-wasm/js/package-lock.json",
            f'\n  "version": "{BASE_VERSION}",',
            f'\n  "version": "{DRIFT_VERSION}",',
        ),
        (
            "tors-wasm/js/package-lock.json",
            f'\n      "version": "{BASE_VERSION}",',
            f'\n      "version": "{DRIFT_VERSION}",',
        ),
        (
            "tors-wasm/js/src/constants.ts",
            f'export const VERSION: string = "{BASE_VERSION}";',
            f'export const VERSION: string = "{DRIFT_VERSION}";',
        ),
        (
            ".release-please-manifest.json",
            f'".": "{BASE_VERSION}"',
            f'".": "{DRIFT_VERSION}"',
        ),
        (
            "pyproject.toml",
            f"tors-documents=={BASE_PIN}.*",
            f"tors-documents=={DRIFT_PIN}.*",
        ),
        (
            "Cargo.lock",
            f'name = "pyo3"\nversion = "{PYO3_VERSION}"',
            f'name = "pyo3"\nversion = "{DRIFT_PYO3}"',
        ),
        (
            "tors-documents/Cargo.lock",
            f'name = "pyo3"\nversion = "{PYO3_VERSION}"',
            f'name = "pyo3"\nversion = "{DRIFT_PYO3}"',
        ),
    ],
    ids=(
        "base-python",
        "base-rust",
        "payload-python",
        "payload-rust",
        "wasm-rust",
        "wasm-npm",
        "wasm-npm-lock",
        "wasm-npm-lock-packages-entry",
        "wasm-typescript",
        "release-manifest",
        "payload-pin",
        "root-pyo3",
        "payload-pyo3",
    ),
)
def test_check_version_rejects_drift_on_every_release_input(
    tmp_path: Path, relative: str, old: str, new: str
) -> None:
    workspace = _version_workspace(tmp_path)
    _replace_once(workspace / relative, old, new)

    done = _check_version(workspace)

    assert done.returncode != 0, done.stdout
    assert relative in done.stderr or "Cargo.lock has" in done.stderr


def test_check_version_rejects_pyo3_missing_from_both_locks(tmp_path: Path) -> None:
    """Equal empty extraction results are not evidence of pyo3 parity."""
    workspace = _version_workspace(tmp_path)
    package = re.compile(
        r'^\[\[package\]\]\nname = "pyo3"\n.*?(?=^\[\[package\]\]\n|\Z)',
        re.MULTILINE | re.DOTALL,
    )
    for relative in ("Cargo.lock", "tors-documents/Cargo.lock"):
        path = workspace / relative
        text, replacements = package.subn("", path.read_text(encoding="utf-8"))
        assert replacements == 1
        path.write_text(text, encoding="utf-8")

    done = _check_version(workspace)

    assert done.returncode != 0, done.stdout
    assert "pyo3" in done.stderr


def test_check_version_passes_on_the_unmodified_workspace(tmp_path: Path) -> None:
    """The isolated rejection fixture must not be unconditionally broken."""
    done = _check_version(_version_workspace(tmp_path))

    assert done.returncode == 0, done.stderr
    assert "version lockstep ok" in done.stdout


def test_check_version_rejects_malformed_wasm_toml(tmp_path: Path) -> None:
    """An intact version line must not make an invalid Cargo manifest pass."""
    workspace = _version_workspace(tmp_path)
    manifest = workspace / "tors-wasm/Cargo.toml"
    manifest.write_text(
        manifest.read_text(encoding="utf-8") + "\nthis is not valid TOML\n",
        encoding="utf-8",
    )

    done = _check_version(workspace)

    assert done.returncode != 0, done.stdout
    assert "version lockstep input missing or unparseable" in done.stderr
    assert "tors-wasm/Cargo.toml" in done.stderr


@pytest.mark.parametrize(
    "relative",
    ["tors-wasm/js/package.json", "tors-wasm/js/package-lock.json"],
    ids=("npm-manifest", "npm-lock"),
)
def test_check_version_rejects_malformed_wasm_json(tmp_path: Path, relative: str) -> None:
    workspace = _version_workspace(tmp_path)
    (workspace / relative).write_text("{not valid JSON\n", encoding="utf-8")

    done = _check_version(workspace)

    assert done.returncode != 0, done.stdout
    assert "version lockstep input missing or unparseable" in done.stderr
    assert relative in done.stderr


def test_check_version_rejects_a_missing_wasm_manifest(tmp_path: Path) -> None:
    """A missing input is a loud failure, not an equal-empty-versions pass.

    The npm package.json is the surface a wasm release most easily forgets to
    bump; its absence must land in the "missing or unparseable" branch (the
    same branch a malformed JSON body takes) rather than leaving the lockstep
    silently green.
    """
    workspace = _version_workspace(tmp_path)
    (workspace / "tors-wasm/js/package.json").unlink()

    done = _check_version(workspace)

    assert done.returncode != 0, done.stdout
    assert "version lockstep input missing or unparseable" in done.stderr
    assert "tors-wasm/js/package.json" in done.stderr


@pytest.mark.parametrize(
    ("relative", "nested_lock_field"),
    [
        ("tors-wasm/Cargo.toml", False),
        ("tors-wasm/js/package.json", False),
        ("tors-wasm/js/package-lock.json", False),
        ("tors-wasm/js/package-lock.json", True),
    ],
    ids=("crate-manifest", "npm-manifest", "npm-lock", "npm-lock-packages-entry"),
)
def test_check_version_rejects_a_missing_wasm_version_field(
    tmp_path: Path, relative: str, nested_lock_field: bool
) -> None:
    workspace = _version_workspace(tmp_path)
    path = workspace / relative
    if relative == "tors-wasm/Cargo.toml":
        _replace_once(path, f'version = "{BASE_VERSION}"\n', "")
    else:
        document = json.loads(path.read_text(encoding="utf-8"))
        if nested_lock_field:
            del document["packages"][""]["version"]
        else:
            del document["version"]
        path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")

    done = _check_version(workspace)

    assert done.returncode != 0, done.stdout
    # Cargo defaults an omitted package version to 0.0.0, so that omission is
    # rejected as drift; absent JSON keys reach the missing/unparseable branch.
    expected = (
        "version lockstep broken"
        if relative == "tors-wasm/Cargo.toml"
        else "version lockstep input missing or unparseable"
    )
    assert expected in done.stderr
    assert relative in done.stderr


def test_check_version_needs_no_cargo_download_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first CI run must parse the manifest before any dependencies are cached."""
    monkeypatch.setenv("CARGO_HOME", str(tmp_path / "empty-cargo-home"))

    done = _check_version(REPO)

    assert done.returncode == 0, done.stderr
    assert "version lockstep ok" in done.stdout


@pytest.mark.parametrize("relative", ["Cargo.toml", "tors-documents/Cargo.toml"])
def test_each_wheel_manifest_owns_the_optimized_unwinding_release_profile(
    relative: str,
) -> None:
    """A dependency manifest does not inherit the root package's profile."""
    text = (REPO / relative).read_text(encoding="utf-8")
    assert "[profile.release]\n" in text
    profile = text.split("[profile.release]\n", 1)[1].split("\n[", 1)[0]

    assert 'lto = "thin"' in profile
    assert "codegen-units = 1" in profile
    assert 'strip = "symbols"' in profile
    assert re.search(r"^\s*panic\s*=", profile, re.MULTILINE) is None


def test_ci_lint_runs_the_version_gate_used_by_make_lint() -> None:
    workflow = (REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    lint_job = re.split(
        r"\n  [a-z][a-z0-9-]*:\n",
        workflow.split("\n  lint:\n", 1)[1],
        maxsplit=1,
    )[0]

    assert re.search(r"^\s+run: make check-version\s*$", lint_job, re.MULTILINE)


def test_make_wasm_test_matches_the_ci_lane() -> None:
    """The documented local entry point cannot silently lose a CI gate."""
    done = subprocess.run(
        [shutil.which("make") or "make", "--no-print-directory", "-n", "wasm-test"],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    assert done.returncode == 0, done.stderr
    commands = (
        "cargo test --locked --manifest-path tors-wasm/Cargo.toml",
        "wasm-pack build tors-wasm --target nodejs --out-dir js/pkg --release",
        "cd tors-wasm/js && npm ci && npm run check && npm run build && npm test",
    )
    positions = [done.stdout.index(command) for command in commands]
    assert positions == sorted(positions)


def test_release_automation_bumps_and_syncs_every_wasm_version_surface() -> None:
    """Every wasm version surface is bumped by release-please, and the two
    lockfiles it cannot bump itself are refreshed by the lock-sync workflow.

    A path missing from `extra-files` leaves a manifest or the public
    TypeScript constant on the previous version; a path missing from the
    lock-sync diff and add allowlist makes the refresh a silent no-op that never reaches the
    release PR. The drift cases above prove `make check-version` rejects
    exactly that state.
    """
    config = json.loads((REPO / "release-please-config.json").read_text(encoding="utf-8"))
    configured_files = config["packages"]["."]["extra-files"]
    extra_files = {
        (entry["path"], entry["jsonpath"])
        for entry in configured_files
        if isinstance(entry, dict)
    }
    assert ("tors-wasm/Cargo.toml", "$.package.version") in extra_files
    assert ("tors-wasm/js/package.json", "$.version") in extra_files
    assert "tors-wasm/js/src/constants.ts" in configured_files

    sync = (REPO / ".github/workflows/release-lock-sync.yml").read_text(encoding="utf-8")
    assert (
        "\n          cargo metadata --manifest-path tors-wasm/Cargo.toml "
        "--format-version 1 > /dev/null\n" in sync
    )
    assert "(cd tors-wasm/js && npm install --package-lock-only --ignore-scripts)" in sync
    diff_allowlist = next(line for line in sync.splitlines() if "git diff --exit-code --" in line)
    add_allowlist = next(line for line in sync.splitlines() if line.strip().startswith("git add "))
    for path in ("tors-wasm/Cargo.lock", "tors-wasm/js/package-lock.json"):
        assert path in diff_allowlist
        assert path in add_allowlist


def _make_database(path: str, overrides: dict[str, str]) -> str:
    env = os.environ.copy()
    for name in ("RUSTC_WRAPPER", "SCCACHE_CACHE_SIZE", "CARGO_INCREMENTAL"):
        env.pop(name, None)
    env.update(overrides, PATH=path)
    done = subprocess.run(
        [shutil.which("make") or "make", "--no-print-directory", "-pn"],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return done.stdout


def _fake_tool(directory: Path, name: str) -> None:
    tool = directory / name
    tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    tool.chmod(0o755)


def test_sccache_defaults_when_it_is_on_path(tmp_path: Path) -> None:
    _fake_tool(tmp_path, "sccache")

    output = _make_database(str(tmp_path), {})

    assert re.search(r"^RUSTC_WRAPPER = sccache$", output, re.MULTILINE)
    assert re.search(r"^SCCACHE_CACHE_SIZE = 5G$", output, re.MULTILINE)
    assert re.search(r"^CARGO_INCREMENTAL := 0$", output, re.MULTILINE)


def test_sccache_disables_incremental_without_overriding_caller_settings(
    tmp_path: Path,
) -> None:
    _fake_tool(tmp_path, "sccache")

    output = _make_database(
        str(tmp_path),
        {
            "RUSTC_WRAPPER": "caller-wrapper",
            "SCCACHE_CACHE_SIZE": "9G",
            "CARGO_INCREMENTAL": "1",
        },
    )

    assert re.search(r"^RUSTC_WRAPPER = caller-wrapper$", output, re.MULTILINE)
    assert re.search(r"^SCCACHE_CACHE_SIZE = 9G$", output, re.MULTILINE)
    assert re.search(r"^CARGO_INCREMENTAL := 0$", output, re.MULTILINE)


def test_nextest_profiles_carry_the_required_runner_policy() -> None:
    config = (REPO / ".config/nextest.toml").read_text(encoding="utf-8")
    default = config.split("[profile.default]\n", 1)[1].split("\n[", 1)[0]
    junit = config.split("[profile.ci.junit]\n", 1)[1]

    assert "fail-fast = false" in default
    assert 'slow-timeout = { period = "60s", terminate-after = 2 }' in default
    assert 'path = "target/nextest/ci/junit.xml"' in junit


def _dry_run_test_target(path: str) -> str:
    env = os.environ.copy()
    env["PATH"] = path
    done = subprocess.run(
        [shutil.which("make") or "make", "--no-print-directory", "-n", "test"],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return done.stdout


def test_make_test_falls_back_to_cargo_test_without_nextest(tmp_path: Path) -> None:
    output = _dry_run_test_target(str(tmp_path))

    assert "cargo test --locked --no-default-features --features full,python\n" in output
    assert "cargo test --locked --no-default-features --features full,documents\n" in output
    assert "cargo test --locked --lib --no-default-features --features redaction,utf16\n" in output
    assert "cargo nextest" not in output


def test_make_test_prefers_nextest_when_it_is_on_path(tmp_path: Path) -> None:
    _fake_tool(tmp_path, "cargo-nextest")

    output = _dry_run_test_target(str(tmp_path))

    assert "cargo nextest run --locked --no-default-features --features full,python\n" in output
    assert "cargo nextest run --locked --no-default-features --features full,documents\n" in output
    assert (
        "cargo nextest run --locked --lib --no-default-features --features redaction,utf16\n"
        in output
    )

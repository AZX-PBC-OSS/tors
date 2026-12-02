"""The development and release gates must reject the drift they claim to catch.

These tests drive the real Makefile against isolated copies of its inputs and
inspect the CI job that contributors rely on to run the same release check.
No repository file is mutated and no compiler or network access is needed.
"""

from __future__ import annotations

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

    The drift cases assert a non-zero exit plus the offending path in stderr; the
    target's own "input missing or unparseable" message names six of those eight
    paths, so a gate whose extraction spells broke and now rejects every tree would
    satisfy them all. This is the case that pins the green path.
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

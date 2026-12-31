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
import sys
from pathlib import Path
from typing import NamedTuple

import pytest

from workflow_yaml import job_steps, step_run, step_with, uncommented_lines, workflow_job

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
    for relative in ("Makefile", "tools/check_cargo_graphs.sh", *VERSION_INPUTS):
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
        (
            "pyproject.toml",
            f'\nversion = "{BASE_VERSION}"\n',
            f'\nversion = "{DRIFT_VERSION}"\n',
        ),
        (
            "Cargo.toml",
            f'\nversion = "{BASE_VERSION}"\n',
            f'\nversion = "{DRIFT_VERSION}"\n',
        ),
        (
            "tors-documents/pyproject.toml",
            f'\nversion = "{BASE_VERSION}"\n',
            f'\nversion = "{DRIFT_VERSION}"\n',
        ),
        (
            "tors-documents/Cargo.toml",
            f'\nversion = "{BASE_VERSION}"\n',
            f'\nversion = "{DRIFT_VERSION}"\n',
        ),
        (
            "tors-wasm/Cargo.toml",
            f'\nversion = "{BASE_VERSION}"\n',
            f'\nversion = "{DRIFT_VERSION}"\n',
        ),
        (
            "tors-wasm/js/package.json",
            f'\n  "version": "{BASE_VERSION}",',
            f'\n  "version": "{DRIFT_VERSION}",',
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


@pytest.mark.parametrize("field", ["top-level", "packages-entry"])
def test_check_version_rejects_drift_on_both_npm_lock_version_fields(
    tmp_path: Path, field: str
) -> None:
    """Both version fields in `package-lock.json` are checked independently of formatting."""
    workspace = _version_workspace(tmp_path)
    lock_path = workspace / "tors-wasm/js/package-lock.json"
    doc = json.loads(lock_path.read_text(encoding="utf-8"))
    if field == "top-level":
        doc["version"] = DRIFT_VERSION
    else:
        doc["packages"][""]["version"] = DRIFT_VERSION
    lock_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    done = _check_version(workspace)

    assert done.returncode != 0, done.stdout
    assert "tors-wasm/js/package-lock.json" in done.stderr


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


def test_check_version_rejects_missing_or_malformed_wasm_manifest(tmp_path: Path) -> None:
    """Missing or corrupt wasm manifests fail closed rather than comparing equal empty strings."""
    workspace = _version_workspace(tmp_path)
    (workspace / "tors-wasm/js/package.json").write_text("{not valid JSON\n", encoding="utf-8")

    done = _check_version(workspace)

    assert done.returncode != 0, done.stdout
    assert "version lockstep input missing or unparseable" in done.stderr
    assert "tors-wasm/js/package.json" in done.stderr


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
    lint_job = workflow_job(REPO / ".github/workflows/ci.yml", "lint")
    runs = [
        run.strip()
        for step in job_steps(lint_job, context="ci.yml:lint")
        if isinstance((run := step.get("run")), str)
    ]
    assert "make check-version" in runs


CARGO_DENY_CHECK_CATEGORIES = ("licenses", "advisories", "bans", "sources")
CARGO_DENY_MANIFEST_PATHS = (
    "Cargo.toml",
    "tors-documents/Cargo.toml",
    "fuzz/Cargo.toml",
    "tors-wasm/Cargo.toml",
)
CARGO_DENY_RESOLVE_FLAGS = ("--all-features", "--locked")
_CI_WORKFLOW = REPO / ".github/workflows/ci.yml"


class CargoDenyCheck(NamedTuple):
    """One `cargo deny` pass: its resolve flags, the manifest it gates, and the
    check categories it runs."""

    flags: tuple[str, ...]
    manifest_path: str
    categories: tuple[str, ...]


def _ci_cargo_deny_checks() -> list[CargoDenyCheck]:
    """The cargo-deny-action steps of ci.yml's lint job, failing closed when a
    step omits an input the Makefile parity needs to compare against."""
    lint_job = workflow_job(_CI_WORKFLOW, "lint")
    assert "if" not in lint_job and "continue-on-error" not in lint_job, (
        "ci.yml:lint job must fail closed; a job condition could skip every "
        "cargo-deny check and continue-on-error could hide their failures"
    )
    checks = []
    for step in job_steps(lint_job, context="ci.yml:lint"):
        uses = step.get("uses")
        if not (
            isinstance(uses, str) and uses.split("@", 1)[0] == "EmbarkStudios/cargo-deny-action"
        ):
            continue
        assert "if" not in step and "continue-on-error" not in step, (
            "ci.yml:lint: cargo-deny step must fail closed; a condition could skip "
            "the check and continue-on-error could hide its failure"
        )
        inputs = step_with(step, context="ci.yml:lint")
        for field in ("arguments", "command-arguments"):
            assert field in inputs, (
                f"ci.yml:lint: a cargo-deny-action step omits '{field}', so its "
                "graph, lockfile, and check set cannot be mirrored by the Makefile"
            )
        checks.append(
            CargoDenyCheck(
                flags=tuple(inputs["arguments"].split()),
                manifest_path=inputs.get("manifest-path", "Cargo.toml"),
                categories=tuple(inputs["command-arguments"].split()),
            )
        )
    assert checks, "ci.yml:lint runs no cargo-deny-action steps"
    return checks


def _parse_cargo_deny_command(words: list[str], *, context: str) -> CargoDenyCheck:
    """Parse the words after `cargo deny` into one check. Anything unreadable
    asserts, so a drifted invocation can never quietly leave the parity."""
    flags: list[str] = []
    manifest_path = "Cargo.toml"
    categories: list[str] = []
    seen_check = False
    index = 0
    while index < len(words):
        word = words[index]
        if word == "check":
            seen_check = True
        elif seen_check:
            categories.append(word)
        elif word == "--manifest-path":
            index += 1
            assert index < len(words), f"{context}: --manifest-path has no value"
            manifest_path = words[index]
        elif word.startswith("--"):
            flags.append(word)
        else:
            raise AssertionError(f"{context}: unreadable cargo deny argument {word!r}")
        index += 1
    assert seen_check, f"{context}: the cargo deny invocation names no check subcommand"
    assert categories, f"{context}: the cargo deny invocation checks no categories"
    return CargoDenyCheck(
        flags=tuple(flags), manifest_path=manifest_path, categories=tuple(categories)
    )


def _make_cargo_deny_checks(target: str) -> list[CargoDenyCheck]:
    """The cargo deny lines `make <target>` would run, from a dry run (nothing
    executes, so this stays fast and touches nothing)."""
    done = subprocess.run(
        [shutil.which("make") or "make", "--no-print-directory", "-n", target],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    checks = [
        _parse_cargo_deny_command(words[2:], context=f"make {target}")
        for line in done.stdout.splitlines()
        if (words := line.split())[:2] == ["cargo", "deny"]
    ]
    assert checks, f"make {target} runs no cargo deny checks"
    return checks


def _canonical_cargo_deny_checks(checks: list[CargoDenyCheck]) -> list[CargoDenyCheck]:
    """Order-independent view of the passes: reordering the four invocations, a
    pass's flags, or its categories runs the same gate, so the parity compares
    multisets (one pass per lockfile, none duplicated), not sequences."""
    return [
        CargoDenyCheck(
            flags=tuple(sorted(check.flags)),
            manifest_path=check.manifest_path,
            categories=tuple(sorted(check.categories)),
        )
        for check in sorted(checks, key=lambda check: check.manifest_path)
    ]


def _assert_cargo_deny_parity(
    local: list[CargoDenyCheck], ci: list[CargoDenyCheck], *, context: str
) -> None:
    """Both sides must gate the same manifests, one pass each, with the same
    resolve flags and check categories."""
    local_checks = _canonical_cargo_deny_checks(local)
    ci_checks = _canonical_cargo_deny_checks(ci)
    assert len(local_checks) == len(ci_checks), (
        f"{context}: {len(local_checks)} cargo deny passes vs {len(ci_checks)} in ci.yml:lint"
    )
    for number, (local_check, ci_check) in enumerate(zip(local_checks, ci_checks, strict=True)):
        assert local_check.manifest_path == ci_check.manifest_path, (
            f"{context}: pass {number} resolves {local_check.manifest_path}, "
            f"ci.yml:lint resolves {ci_check.manifest_path}"
        )
        assert local_check.flags == ci_check.flags, (
            f"{context}: pass {number} resolves with {local_check.flags}, "
            f"ci.yml:lint with {ci_check.flags}"
        )
        assert local_check.categories == ci_check.categories, (
            f"{context}: pass {number} checks {local_check.categories}, "
            f"ci.yml:lint checks {ci_check.categories}"
        )


def _assert_ci_cargo_deny_contract(ci_checks: list[CargoDenyCheck]) -> None:
    """Pin the four independent CI passes without coupling them to step order."""
    assert sorted(check.manifest_path for check in ci_checks) == sorted(
        CARGO_DENY_MANIFEST_PATHS
    )
    for check in ci_checks:
        assert sorted(check.flags) == sorted(CARGO_DENY_RESOLVE_FLAGS)
        assert sorted(check.categories) == sorted(CARGO_DENY_CHECK_CATEGORIES)


@pytest.mark.parametrize(
    "step_override", ["if: false", "continue-on-error: true"], ids=["skipped", "ignored-failure"]
)
def test_ci_cargo_deny_steps_must_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, step_override: str
) -> None:
    workflow = tmp_path / "ci.yml"
    workflow.write_text(
        "jobs:\n"
        "  lint:\n"
        "    steps:\n"
        "      - uses: EmbarkStudios/cargo-deny-action@bb119f768ea239e765aeaef5769558d4f21213aa\n"
        f"        {step_override}\n"
        "        with:\n"
        "          arguments: --all-features --locked\n"
        "          command-arguments: licenses advisories bans sources\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(f"{__name__}._CI_WORKFLOW", workflow)

    with pytest.raises(AssertionError, match="cargo-deny.*must fail closed"):
        _ci_cargo_deny_checks()


def test_ci_lint_job_cannot_skip_cargo_deny_steps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workflow = tmp_path / "ci.yml"
    shutil.copy2(_CI_WORKFLOW, workflow)
    _replace_once(workflow, "  lint:\n", "  lint:\n    if: false\n")
    monkeypatch.setattr(f"{__name__}._CI_WORKFLOW", workflow)

    with pytest.raises(AssertionError, match="lint job must fail closed"):
        _ci_cargo_deny_checks()


def test_make_lint_and_deny_run_the_ci_lint_job_cargo_deny_checks() -> None:
    """`make lint` claims to mirror ci.yml's lint job and `make deny` is the
    documented local licensing gate: both must run exactly the four passes CI
    runs, one per independent lockfile, with the same flags and categories."""
    ci_checks = _ci_cargo_deny_checks()
    _assert_ci_cargo_deny_contract(ci_checks)

    for target in ("lint", "deny"):
        _assert_cargo_deny_parity(
            _make_cargo_deny_checks(target), ci_checks, context=f"make {target}"
        )


@pytest.mark.parametrize("target", ["lint", "deny"])
@pytest.mark.parametrize(
    "cargo_state", ["failing", "missing"], ids=["failing-cargo", "missing-cargo"]
)
def test_make_cargo_deny_failure_stops_the_target(
    tmp_path: Path, target: str, cargo_state: str
) -> None:
    """A failing or missing cargo must fail `make lint` and `make deny` at the
    first deny pass, not let later passes or later lint commands run."""
    workspace = _version_workspace(tmp_path / "workspace")
    for source in (REPO / "src").rglob("*.rs"):
        destination = workspace / source.relative_to(REPO)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text("", encoding="utf-8")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("sh", "bash", "sed", "grep", "head"):
        target_tool = shutil.which(name)
        assert target_tool is not None, f"required tool {name!r} is not on PATH"
        (bin_dir / name).symlink_to(target_tool)
    (bin_dir / "python3").symlink_to(sys.executable)

    after_log = tmp_path / "after-deny.log"
    for name in ("uv", "uvx"):
        tool = bin_dir / name
        tool.write_text(
            "#!/bin/sh\n"
            'printf \'%s %s\\n\' "${0##*/}" "$*" >> "$TORS_TEST_AFTER_DENY_LOG"\n'
            "exit 0\n",
            encoding="utf-8",
        )
        tool.chmod(0o755)

    cargo_log = tmp_path / "cargo.log"
    if cargo_state == "failing":
        cargo = bin_dir / "cargo"
        cargo.write_text(
            "#!/bin/sh\n"
            "{\n"
            "  printf 'call'\n"
            "  for arg in \"$@\"; do printf ' %s' \"$arg\"; done\n"
            "  printf '\\n'\n"
            "} >> \"$TORS_TEST_CARGO_LOG\"\n"
            "case \"$1\" in\n"
            "  deny)\n"
            "    exit 1\n"
            "    ;;\n"
            "  metadata)\n"
            "    printf '{\"packages\":[{\"version\":\"%s\"}]}\\n' \"$TORS_TEST_VERSION\"\n"
            "    ;;\n"
            "  tree)\n"
            "    case \"$*\" in\n"
            "      *tors-wasm/Cargo.toml*) printf 'unicode-normalization v0.1.25\\n' ;;\n"
            "      *--features\\ fold\\ *) printf 'unicode-normalization v0.1.25\\n' ;;\n"
            "      *--features\\ encoding\\ *) printf 'encoding_rs v0.8.44\\n' ;;\n"
            "      *--features\\ search\\ *) printf 'aho-corasick v1.1.5\\n' ;;\n"
            "      *--features\\ regex\\ *) printf 'regex v1.12.2\\n' ;;\n"
            "      *--features\\ phonetic\\ *) printf 'rphonetic v4.0.0\\nregex v1.12.2\\n' ;;\n"
            "      *--features\\ random\\ *) printf 'rand v0.10.5\\n' ;;\n"
            "      *--features\\ hashing\\ *) printf 'rs_merkle v1.5.0\\n' ;;\n"
            "      *--features\\ json\\ *) printf 'jsonschema v0.65.0\\nregex v1.12.2\\n' ;;\n"
            "      *--features\\ diff\\ *) printf 'similar v3.2.1\\n' ;;\n"
            "      *--features\\ grounding\\ *) printf 'unicode-normalization v0.1.25\\n' ;;\n"
            "      *--features\\ normalize\\ *) printf 'unicode-normalization v0.1.25\\n' ;;\n"
            "      *--features\\ chunk\\ *) printf 'fastcdc v5.0.0\\n' ;;\n"
            "      *--features\\ chunk-quality\\ *) printf 'twox-hash v2.1.5\\n' ;;\n"
            "      *--features\\ retrieval\\ *) printf 'rust-stemmers v1.2.0\\n' ;;\n"
            "      *) printf 'memchr v2.8.3\\n' ;;\n"
            "    esac\n"
            "    ;;\n"
            "esac\n"
            "exit 0\n",
            encoding="utf-8",
        )
        cargo.chmod(0o755)

    env = os.environ.copy()
    for name in ("RUSTC_WRAPPER", "SCCACHE_CACHE_SIZE", "CARGO_INCREMENTAL"):
        env.pop(name, None)
    env["PATH"] = str(bin_dir)
    env["TORS_TEST_VERSION"] = BASE_VERSION
    env["TORS_TEST_CARGO_LOG"] = str(cargo_log)
    env["TORS_TEST_AFTER_DENY_LOG"] = str(after_log)

    done = subprocess.run(
        [shutil.which("make") or "make", "--no-print-directory", target],
        cwd=workspace,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    assert done.returncode != 0, done.stdout + done.stderr
    no_later_output = after_log.read_text(encoding="utf-8") if after_log.exists() else ""
    assert not no_later_output, (
        f"make {target} ran later commands after cargo-deny failed:\n{no_later_output}"
    )
    deny_calls = []
    if cargo_log.exists():
        deny_calls = [
            line
            for line in cargo_log.read_text(encoding="utf-8").splitlines()
            if line.split()[1] == "deny"
        ]
    if cargo_state == "failing":
        assert len(deny_calls) == 1, (
            f"make {target} must stop at the first failing cargo deny pass: {deny_calls}"
        )


def test_make_lint_feature_boundary_rejects_forbidden_crate(tmp_path: Path) -> None:
    """A forbidden crate in a feature tree must fail `make lint` itself.

    The checked-in feature-graph script uses explicit `if ... exit 1` checks:
    a negated pipeline under `set -e` is ignored, so the target would continue
    past the failed check and could exit zero after running later commands.
    """
    workspace = _version_workspace(tmp_path / "workspace")
    for source in (REPO / "src").rglob("*.rs"):
        destination = workspace / source.relative_to(REPO)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text("", encoding="utf-8")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("sh", "bash", "sed", "grep", "head"):
        target_tool = shutil.which(name)
        assert target_tool is not None, f"required tool {name!r} is not on PATH"
        (bin_dir / name).symlink_to(target_tool)
    (bin_dir / "python3").symlink_to(sys.executable)

    after_log = tmp_path / "after-gate.log"
    for name in ("uv", "uvx"):
        tool = bin_dir / name
        tool.write_text(
            "#!/bin/sh\n"
            'printf \'%s %s\\n\' "${0##*/}" "$*" >> "$TORS_TEST_AFTER_GATE_LOG"\n'
            "exit 0\n",
            encoding="utf-8",
        )
        tool.chmod(0o755)

    cargo = bin_dir / "cargo"
    cargo.write_text(
        "#!/bin/sh\n"
        "case \"$1\" in\n"
        '  metadata) printf \'{"packages":[{"version":"%s"}]}\\n\' "$TORS_TEST_VERSION" ;;\n'
        "  deny) exit 0 ;;\n"
        "  tree)\n"
        "    case \"$*\" in\n"
        "      *tors-wasm/Cargo.toml*) printf 'unicode-normalization v0.1.25\\n' ;;\n"
        "      *--features\\ fold\\ *) "
        "printf 'unicode-normalization v0.1.25\\nmemchr v2.8.3\\n' ;;\n"
        "      *--features\\ encoding\\ *) printf 'encoding_rs v0.8.44\\n' ;;\n"
        "      *--features\\ search\\ *) printf 'aho-corasick v1.1.5\\n' ;;\n"
        "      *--features\\ regex\\ *) printf 'regex v1.12.2\\n' ;;\n"
        "      *--features\\ phonetic\\ *) printf 'rphonetic v4.0.0\\nregex v1.12.2\\n' ;;\n"
        "      *--features\\ random\\ *) printf 'rand v0.10.5\\n' ;;\n"
        "      *--features\\ hashing\\ *) printf 'rs_merkle v1.5.0\\n' ;;\n"
        "      *--features\\ json\\ *) printf 'jsonschema v0.65.0\\nregex v1.12.2\\n' ;;\n"
        "      *--features\\ diff\\ *) printf 'similar v3.2.1\\n' ;;\n"
        "      *--features\\ grounding\\ *) printf 'unicode-normalization v0.1.25\\n' ;;\n"
        "      *--features\\ normalize\\ *) printf 'unicode-normalization v0.1.25\\n' ;;\n"
        "      *--features\\ chunk\\ *) printf 'fastcdc v5.0.0\\n' ;;\n"
        "      *--features\\ chunk-quality\\ *) printf 'twox-hash v2.1.5\\n' ;;\n"
        "      *--features\\ retrieval\\ *) printf 'rust-stemmers v1.2.0\\n' ;;\n"
        "      *) printf 'memchr v2.8.3\\n' ;;\n"
        "    esac ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    cargo.chmod(0o755)

    env = os.environ.copy()
    for name in ("RUSTC_WRAPPER", "SCCACHE_CACHE_SIZE", "CARGO_INCREMENTAL"):
        env.pop(name, None)
    env["PATH"] = str(bin_dir)
    env["TORS_TEST_VERSION"] = BASE_VERSION
    env["TORS_TEST_AFTER_GATE_LOG"] = str(after_log)

    done = subprocess.run(
        [shutil.which("make") or "make", "--no-print-directory", "lint"],
        cwd=workspace,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    later = after_log.read_text(encoding="utf-8") if after_log.exists() else ""
    assert done.returncode != 0, (
        "make lint accepted a forbidden memchr in the standalone fold graph; "
        f"later commands ran:\n{later}"
    )
    no_later_output = after_log.read_text(encoding="utf-8") if after_log.exists() else ""
    assert not no_later_output, (
        f"make lint ran later commands after the feature graph failed:\n{no_later_output}"
    )


def test_cargo_deny_contract_allows_pass_flag_and_category_reordering() -> None:
    """Reordering independent passes or their arguments preserves the gate and
    must not make the parity guard fail."""
    ci_checks = _ci_cargo_deny_checks()
    reordered = [
        check._replace(
            flags=tuple(reversed(check.flags)),
            categories=tuple(reversed(check.categories)),
        )
        for check in reversed(ci_checks)
    ]

    _assert_ci_cargo_deny_contract(reordered)
    _assert_cargo_deny_parity(ci_checks, reordered, context="reordered CI gate")


def test_cargo_deny_parity_fails_when_a_local_pass_loses_a_piece() -> None:
    """Dropping one manifest, resolve flag, or check category on the local side
    must fail the parity assertion, not quietly compare a shorter gate as equal."""
    ci_checks = _ci_cargo_deny_checks()

    with pytest.raises(AssertionError, match="cargo deny passes"):
        _assert_cargo_deny_parity(ci_checks[:-1], ci_checks, context="drifted make gate")

    lost_flag = [ci_checks[0]._replace(flags=()), *ci_checks[1:]]
    with pytest.raises(AssertionError, match="resolves with"):
        _assert_cargo_deny_parity(lost_flag, ci_checks, context="drifted make gate")

    lost_category = [
        ci_checks[0]._replace(categories=CARGO_DENY_CHECK_CATEGORIES[:3]),
        *ci_checks[1:],
    ]
    with pytest.raises(AssertionError, match=r"pass 0 checks \("):
        _assert_cargo_deny_parity(lost_category, ci_checks, context="drifted make gate")


@pytest.mark.parametrize(
    ("words", "expected"),
    [
        (["--all-features", "--locked"], "names no check subcommand"),
        (["check"], "checks no categories"),
        (["--manifest-path"], "has no value"),
        (["--locked", "pyo3", "check", "licenses"], "unreadable cargo deny argument"),
    ],
    ids=("no-check", "no-categories", "valueless-manifest-path", "stray-word"),
)
def test_cargo_deny_command_parser_fails_closed(words: list[str], expected: str) -> None:
    """A cargo deny line the parity cannot read must assert, never drop out."""
    with pytest.raises(AssertionError, match=expected):
        _parse_cargo_deny_command(words, context="make deny")


def _parse_clippy_command(line: str, *, context: str) -> str:
    """Read one cargo clippy invocation, failing closed on blank, truncated, or
    shell-composed lines that the exact Makefile/CI parity cannot compare."""
    stripped = line.strip()
    words = stripped.split()
    assert words[:2] == ["cargo", "clippy"] and len(words) > 2, (
        f"{context}: unreadable cargo clippy line {line!r}"
    )
    assert not any(
        word in {"&&", "||", ";", "|", "&", ">", ">>", "<", "`"} for word in words
    ), f"{context}: unreadable cargo clippy line {line!r}"
    return stripped


def _ci_lint_clippy_commands() -> list[str]:
    """The cargo clippy steps of ci.yml's lint job, failing closed when the lint
    job or a clippy step can be skipped or a step body cannot be read as clippy
    commands."""
    lint_job = workflow_job(_CI_WORKFLOW, "lint")
    assert "if" not in lint_job and "continue-on-error" not in lint_job, (
        "ci.yml:lint job must fail closed; a job condition could skip every "
        "clippy lane and continue-on-error could hide their failures"
    )
    commands: list[str] = []
    for step in job_steps(lint_job, context="ci.yml:lint"):
        name = step.get("name")
        named_clippy = isinstance(name, str) and "clippy" in name.lower()
        run = step.get("run")
        if not isinstance(run, str):
            assert not named_clippy, (
                f"ci.yml:lint: clippy step {name!r} has no string 'run' body"
            )
            continue
        lines = [
            line.strip()
            for line in uncommented_lines(run).splitlines()
            if line.strip()
        ]
        if not named_clippy and not any(
            line.split()[:2] == ["cargo", "clippy"] for line in lines
        ):
            continue
        assert "if" not in step and "continue-on-error" not in step, (
            "ci.yml:lint: cargo clippy step must fail closed; a condition could skip "
            "the lane and continue-on-error could hide its failure"
        )
        assert lines, f"ci.yml:lint: clippy step {name!r} runs no commands"
        commands.extend(
            _parse_clippy_command(line, context="ci.yml:lint") for line in lines
        )
    assert commands, "ci.yml:lint runs no cargo clippy commands"
    return commands


def _make_lint_clippy_commands() -> list[str]:
    """The cargo clippy lines `make lint` would run, from a dry run (nothing
    executes, so this stays fast and touches nothing)."""
    done = subprocess.run(
        [shutil.which("make") or "make", "--no-print-directory", "-n", "lint"],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    commands = [
        _parse_clippy_command(line, context="make lint")
        for line in done.stdout.splitlines()
        if line.strip().split()[:2] == ["cargo", "clippy"]
    ]
    assert commands, "make lint runs no cargo clippy commands"
    return commands


def _assert_clippy_parity(local: list[str], ci: list[str], *, context: str) -> None:
    """Both sides must run the same cargo clippy lanes in the same order: the
    fuzz lane is deliberately last so fast core failures surface first."""
    assert len(local) == len(ci), (
        f"{context}: {len(local)} cargo clippy lanes vs {len(ci)} in ci.yml:lint"
    )
    for number, (local_command, ci_command) in enumerate(zip(local, ci, strict=True)):
        assert local_command == ci_command, (
            f"{context}: cargo clippy lane {number} runs {local_command!r}, "
            f"ci.yml:lint runs {ci_command!r}"
        )


def test_make_lint_runs_the_ci_lint_job_clippy_lanes() -> None:
    """`make lint` must run exactly the clippy lanes ci.yml's lint job runs, in
    the same order and spelling, so neither gate can quietly drift."""
    _assert_clippy_parity(
        _make_lint_clippy_commands(),
        _ci_lint_clippy_commands(),
        context="make lint",
    )


@pytest.mark.parametrize("drift", ["missing", "reordered"])
def test_clippy_parity_fails_when_a_ci_lane_drifts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, drift: str
) -> None:
    """Dropping or reordering one clippy lane in the lint job must fail the
    parity assertion, not quietly compare different gates as equal."""
    workflow = tmp_path / "ci.yml"
    shutil.copy2(_CI_WORKFLOW, workflow)
    if drift == "missing":
        _replace_once(
            workflow,
            "      - name: Cargo clippy (standalone fold)\n"
            "        # The standalone folding surface: the complete folding API with only\n"
            "        # unicode-normalization (never the redaction crates or the lean graph).\n"
            "        run: cargo clippy --locked --all-targets --no-default-features "
            "--features fold -- -D warnings\n"
            "\n",
            "",
        )
        expected = "cargo clippy lanes"
    else:
        first = (
            "run: cargo clippy --locked --all-targets -- -D warnings"
        )
        second = (
            "run: cargo clippy --locked --all-targets --no-default-features "
            "--features full,python -- -D warnings"
        )
        _replace_once(workflow, first, "run: __reordered_clippy_lane__")
        _replace_once(workflow, second, first)
        _replace_once(workflow, "run: __reordered_clippy_lane__", second)
        expected = "cargo clippy lane"
    monkeypatch.setattr(f"{__name__}._CI_WORKFLOW", workflow)

    with pytest.raises(AssertionError, match=expected):
        _assert_clippy_parity(
            _make_lint_clippy_commands(),
            _ci_lint_clippy_commands(),
            context="drifted make lint",
        )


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
        (entry["path"], entry["jsonpath"]) for entry in configured_files if isinstance(entry, dict)
    }
    assert ("tors-wasm/Cargo.toml", "$.package.version") in extra_files
    assert ("tors-wasm/js/package.json", "$.version") in extra_files
    assert "tors-wasm/js/src/constants.ts" in configured_files

    sync_job = workflow_job(REPO / ".github/workflows/release-lock-sync.yml", "sync-locks")
    refresh_script = uncommented_lines(
        step_run(
            sync_job,
            "Refresh lockfiles to the release PR's versions",
            context="release-lock-sync.yml:sync-locks",
        )
    )
    push_lines = uncommented_lines(
        step_run(
            sync_job,
            "Push the sync back into the release PR",
            context="release-lock-sync.yml:sync-locks",
        )
    ).splitlines()
    assert "cargo metadata --manifest-path tors-wasm/Cargo.toml" in refresh_script
    assert "npm install --package-lock-only --ignore-scripts" in refresh_script
    diff_allowlist = next(line for line in push_lines if "git diff --exit-code --" in line)
    add_allowlist = next(line for line in push_lines if line.strip().startswith("git add "))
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
    assert (
        "cargo test --locked --no-default-features --features full,documents,pdf-render-tests\n"
        in output
    )
    assert "cargo test --locked --manifest-path tors-documents/Cargo.toml\n" in output
    assert "cargo test --locked --lib --no-default-features --features redaction,utf16\n" in output
    assert "cargo nextest" not in output


def test_make_test_prefers_nextest_when_it_is_on_path(tmp_path: Path) -> None:
    _fake_tool(tmp_path, "cargo-nextest")

    output = _dry_run_test_target(str(tmp_path))

    assert "cargo nextest run --locked --no-default-features --features full,python\n" in output
    assert "cargo nextest run --locked --no-default-features --features full,documents\n" in output
    assert (
        "cargo nextest run --locked --no-default-features "
        "--features full,documents,pdf-render-tests\n"
    ) in output
    assert "cargo nextest run --locked --manifest-path tors-documents/Cargo.toml\n" in output
    assert (
        "cargo nextest run --locked --lib --no-default-features --features redaction,utf16\n"
        in output
    )

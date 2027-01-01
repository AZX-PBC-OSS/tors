# Contributing

Thanks for your interest in contributing to `tors`!

## Setup

```sh
uv sync --locked --extra documents --group docs
```

Every command after that takes `--no-sync` (a bare `uv run` re-resolves the environment and
can silently drop the Rust extension build). The `--extra documents` is required: it
keeps the tors-documents payload wheel installed. A plain `uv sync --locked` would
uninstall the payload, and the pytest suite's documents gates would silently skip at
module level (the same hazard `make install`/`make dev` and CI's sync step avoid by
always carrying the extra). The `--group docs` matters for the same exactness reason:
the docs group is non-default, and `make lint`'s mkdocs gate needs it installed.

The repo pins its Python interpreter with `.python-version` (`3.14.10`), so local
`uv` commands resolve to that version automatically; use `UV_PYTHON=3.14.10` when
an explicit environment pin is wanted (CI's matrix legs set `UV_PYTHON` to each
leg's interpreter).

After changing Rust code, rebuild with `make dev`: it re-syncs both extension
wheels (`tors` and `tors-documents`) and clears the stale extension shadows a
bare `uv sync` can leave behind, so pytest never imports a stale `.so`.

The Rust MSRV is `1.90.0` (`rust-version` in the root, `tors-documents`, and
`tors-wasm` manifests); CI's `msrv` job runs `cargo check` over every shipped
graph on exactly `1.90.0` and runs the pure-Rust core's library unit tests
alongside them (`cargo +1.90.0 test --locked --lib --no-default-features --features full`),
so a toolchain-only stdlib feature or incompatible dev-dependency fails there
even when stable builds locally. That is also why every host dev-dependency
resolves under `1.90.0` and the PDF renderer the `pdf_impl` oracles need is a
cargo feature (`pdf-render-tests`) rather than a dev-dependency:
dev-dependencies resolve for every host test target, and the renderer's own
graph requires a newer rustc.

`make check`, `make lint`, and `make deny` require `cargo-deny` on PATH:
install it once with `cargo install cargo-deny --locked` (about a minute).

## Before you open a PR

One command runs the full pre-PR gate:

```sh
make check
```

`make check` wraps `make lint` and `make test`, and it requires `cargo-deny` on
PATH (`cargo install cargo-deny --locked`, about a minute). `make lint` is the
ci.yml lint job: fmt and clippy across the shipped aggregate and manifest
configurations (the lean `redaction,utf16` graph and its WASM-clean crate and
wall-clock invariants included), standalone `fold` clippy, and per-surface
feature compile and dependency-tree boundaries, the four `cargo deny` checks (the root,
`tors-documents/`, `fuzz/`, and `tors-wasm/` lockfiles, each with
`--all-features --locked`), the version-lockstep check, a compile check of the
fuzz crate's binaries (the two pdf_oxide-excluded harnesses are in no run
list, so this is the only gate that keeps them building), the strict docs
build, rustdoc, ruff, and pyright. It needs `cargo-deny` on PATH for the four
licensing passes. `make test` wraps the pytest and Rust test lines
(cargo-nextest when it is on PATH, `cargo test` otherwise) plus the extension
rebuild.

The gate presupposes Setup's `--extra documents`: the payload wheel must still
be installed (`--no-sync` never reinstalls it), or the documents gates skip at
module level in pytest: a green run that validated nothing on the document
side. The pytest suite has two lanes that CI
does not run on every matrix leg: `timing` (the process-CPU, GIL-heartbeat,
and wall-time measurement cells; slow, load-sensitive) and `sweep` (the
exhaustive parity batteries; Python-version-independent). Neither lane is
confined to one module:
cells are marked where they sit, right across the suite, so this paragraph
deliberately does not enumerate them (a hand-copied list drifts) —
`pytest --collect-only -m timing` (or `-m sweep`) lists them. Local runs
(`pytest`, `make test`) execute everything, marker or not, while CI's matrix
legs run `-m "not timing and not sweep"` and one dedicated `test-heavy` job
runs both lanes once, so those contracts gate every push without paying them
on every leg.

`make deny` runs just the licensing gate: the permissive-only dependency
allowlist and the advisory/ban policy live in `deny.toml`, and it checks the
same four lockfiles (root, `tors-documents/`, `fuzz/`, `tors-wasm/`) that
`make lint` gates. It uses the `cargo-deny` binary installed during Setup.

`make wasm-test` runs the main local WASM lane from `ci.yml`'s `wasm-node`
job: the host Rust tests over the pure-Rust cores, the `wasm-pack` release
build, then the npm package's check/build/test. The npm suite runs on the
host's Node version locally; CI additionally repeats it on the declared Node
22 floor. The target requires `wasm-pack` on PATH and the wasm32 target, and
its `npm ci` step needs the registry, so it is not offline-capable.

Dependency refreshes age first: `.cargo/config.toml`'s
`global-min-publish-age` (Cargo 1.100+) and `pyproject.toml`'s `[tool.uv]`
`exclude-newer` both enforce a 3-day cooldown, so routine `uv lock` and
`cargo update` skip registry releases younger than 3 days in the highest-risk
supply-chain window. Override only for an urgent security advisory fix.

If a change must regenerate `src/html_table.rs` (a Python release changed the
HTML entity tables): `make gen-html-table`, and update the pinned counts in
`src/html_impl.rs`'s length-pin test, as part of the same change.

Also update `README.md` and `docs/` if your change affects behavior or the public API: a
stale doc is treated as a defect, the same severity as a stale test.

## Fuzzing

`fuzz/` holds `cargo-fuzz` (libFuzzer) targets for the parsing/decoding/scoring
cores most exposed to raw adversarial input — encoding and canonicalisation,
chunking, grounding, JSON repair, redaction, PII/secret scanning, and the
document inspection/structure surfaces. `fuzz/Cargo.toml`'s `[[bin]]` entries are
the source of truth for the list and the CI run lists are kept in lockstep with
it; this paragraph deliberately does not enumerate them (a hand-copied list
drifts). These call the `*_impl.rs` cores directly (no pyo3 boundary, no Python
interpreter needed) and check
crash-freedom plus a few cross-function invariants (`utf8_is_valid` must never
disagree with `decode_utf8`'s own success/failure; a zero-cost identity return
must never be a false positive). This is a different bug class than the
hypothesis-based Python tests, which shape input around documented contracts
rather than raw adversarial bytes.

Requires nightly and `cargo-fuzz`:

```sh
rustup install nightly
cargo install cargo-fuzz --locked
```

`make fuzz-quick` runs every target for 30 seconds each (a smoke pass; run it
before a PR that touches any of the covered functions); `make fuzz`
runs them without a time limit (stop with Ctrl-C). Both pass the target's
gitignored `fuzz/corpus/<target>/` directory first (libFuzzer writes newly
discovered units only there) and, when the target has one, the tracked
`fuzz/seeds/<target>/` directory as a read-only corpus second: a curated seed
is what makes a short pass reach an exact 36-byte UUID, ISO date, IPv4, or
OOXML shape an unseeded run cannot synthesize. For raw byte-slice targets, add
the input as a small file there (UTF-8 for text grammars, raw bytes for binary
formats such as `documents_vtt`); for typed `Arbitrary` targets such as
`documents_nonpdf`, seeds are binary-framed for `Input<'a>` as
`<u32 selector><u16 LE ceiling><remaining payload>` (a raw ZIP starting with
`PK\x03\x04` dropped into `fuzz/seeds/documents_nonpdf/` has selector bytes
`0x04034b50`, which `arbitrary` maps to variant 0 — `NonPdfFormat::Html` —
silently testing HTML instead of XLSX). The enum has 18 variants, so a
selector is mapped through `(selector * 18) >> 32`. To regenerate the XLSX
seed, build a deterministic workbook ZIP with `_xlsx_package` in
`tests/documents.py`, prepend `struct.pack("<IH", 0x44444445, len(zip_bytes))`
(selecting `NonPdfFormat::Xlsx` with `ceiling == len(zip_bytes)`), write it to
`fuzz/seeds/documents_nonpdf/xlsx_temporal_structure`, and confirm startup
validation passes with `cargo +nightly fuzz run -O documents_nonpdf
fuzz/seeds/documents_nonpdf -- -runs=0` (which runs `verify_xlsx_seed` in the
target's `init` hook and replays the seed read-only). The PPTX seed is framed
the same way: build a deck with `generate_pptx_structure` in `tests/documents.py`,
prepend `struct.pack("<IH", 0x6AAAAAAA, len(zip_bytes))` (selecting
`NonPdfFormat::Pptx`), write it to
`fuzz/seeds/documents_nonpdf/pptx_structure`, and confirm `verify_pptx_seed`
passes the same way; `tests/test_documents_structure.py` also replays that seed
through `document_structure`, so a seed that stops being a deck fails the test
suite rather than silently leaving the pptx contract unexercised. The
transcript seed directory `fuzz/seeds/documents_vtt/` holds raw WebVTT/SRT
bytes (no framing); `documents_vtt` re-verifies every committed seed at startup.
The `fuzz/` crate is
intentionally outside the Cargo workspace, so it never affects the main
`cargo build`/`cargo test` at the repo root. A crash writes a repro case to
`fuzz/artifacts/<target>/` (gitignored, local-only). Reproduce it directly
with `cargo +nightly fuzz run -O <target> fuzz/artifacts/<target>/<crash-file>`.
`make fuzz-quick`, `make fuzz`, and CI run every target uniformly with
cargo-fuzz's `-O` flag so `fuzz/Cargo.toml`'s `[profile.release]` controls
debug assertions and overflow checks per package in one shared build profile:
`tors-core` and all other crates keep `debug-assertions = true` and
`overflow-checks = true`, while `[profile.release.package.office_oxide]`
disables them only for `office_oxide 0.1.17` (whose
`pptx::slide::skip_to_end_of` has an unchecked depth decrement on malformed
slide XML). Pass `-O` when invoking targets directly too
(`cargo +nightly fuzz run -O <target> ...`) so local runs reuse that same
cached profile instead of building a second global `-Cdebug-assertions` copy.

## Commit style

PR titles must follow [Conventional Commits](https://www.conventionalcommits.org/)
(`feat:`, `fix:`, `docs:`, etc.): enforced by CI and parsed by release-please to decide the
next version and CHANGELOG entry. The allowed types are `feat`, `fix`, `docs`,
`style`, `refactor`, `perf`, `test`, `chore`, `ci`, and `build`, and the subject
must start with a lowercase letter (commitlint's `subjectPattern`). Do not
hand-edit `CHANGELOG.md` or bump the version in
`pyproject.toml`/`Cargo.toml` yourself; release-please owns all three (see
`release-please-config.json`'s `extra-files` entry, which keeps Cargo.toml's version in
step with pyproject.toml's on every release).

## Releasing

One release ships four artifacts: the `tors` wheels + sdist and the
`tors-documents` wheels to PyPI, the `tors-core` crate to crates.io, and the
`@azx-pbc/tors` package to npm. The
`tors-documents` wheel is version-locked to `tors` (same number, one release
PR, two wheels), and `publish.yml`'s `version-lockstep` job asserts the
lockstep before uploading. The `tors[documents]` extra pins the payload by
minor, so a stale pin would install the new base beside the previous minor's
payload. Drift is therefore a build failure, not a user-visible bug.

Release-please owns every version: the release PR it opens from Conventional
Commits bumps `pyproject.toml`, `Cargo.toml`, `tors-documents/Cargo.toml`,
`tors-documents/pyproject.toml`, `tors-wasm/Cargo.toml`,
`tors-wasm/js/package.json`, and `tors-wasm/js/src/constants.ts` together
(`release-please-config.json`'s `extra-files`), and `release-lock-sync.yml`
refreshes `uv.lock`, the four `Cargo.lock`s (root, `tors-documents/`,
`tors-wasm/`, and `fuzz/`), and `tors-wasm/js/package-lock.json` on the PR
itself. Never hand-bump any of those files.

Merging the release PR cuts the tag but does not publish: a tag cut with
`GITHUB_TOKEN` cannot start a workflow run (see `release-please.yml`'s header,
which prints this reminder with the tag name on every release). Unless the
optional GitHub App token described there is configured, trigger the publish
run by hand: Actions → publish → Run workflow → select the new tag `vX.Y.Z`.
That one run publishes everything: the base jobs, the documents jobs, the
crates.io job, and the npm job run from the same workflow file.

Patch releases on an older line use a `release/X.Y` maintenance branch (for
example `release/0.30`, branched from its `vX.Y.Z` tag): branch from the tag,
cherry-pick the `fix` commits onto it, and never merge `main` into it. A push
to the `release/**` branch runs release-please with that branch as its target,
so it opens the patch release PR against the maintenance branch. Without the
App token, run `release-lock-sync` manually against the PR branch
(`release-please--branches--release/X.Y`) before merging; then merge and publish
as usual.

### One-time publishing setup

The base `tors` PyPI project, the `tors-core` crates.io crate, and the `pypi`
and `crates-io` GitHub environments are already configured (crates.io has had
a Trusted Publisher on this repo since `tors-core` 0.3.1). The `npm` environment
is also hardened with required reviewers and a `v*` tag policy. Before the first
`@azx-pbc/tors` release, its npm Trusted Publisher must name owner `AZX-PBC-OSS`,
repository `tors`, workflow `publish.yml`, environment `npm`, and allow direct
`npm publish`; the workflow deliberately stores no npm token. One setup remains,
required once, before the first `tors-documents` release tag:

- **PyPI pending publisher** (no API token exists or is needed anywhere). On
  pypi.org, logged in as the account that
  will own the project: account menu → *Publishing* → *Add a pending
  publisher*, with exactly:
  - Project name: `tors-documents`
  - Owner: `AZX-PBC-OSS`
  - Repository: `tors`
  - Workflow filename: `publish.yml`
  - Environment name: `pypi`

  A pending publisher is required before the first release because PyPI
  refuses a Trusted Publishing upload for a project that does not exist yet;
  with this in place, the first `publish-documents` run creates the project
  and every later release authenticates the same way. The `environment: pypi`
  the workflow's jobs declare (publish.yml) must match the environment name
  entered here exactly; it is part of the OIDC claim PyPI verifies.

- **GitHub environment `pypi`**: Settings → Environments → `pypi`, already in
  use by the base `publish` job; `publish-documents` reuses it, and a Trusted
  Publishing identity is per PyPI project, not per environment, so nothing new
  is needed here. (Only create protection rules if you want a human approval
  gate in front of registry uploads; they then apply to both PyPI jobs.)

Nothing is needed on the crates.io side for the documents work: the four
engines (`pdf_oxide`, `anydoc`, `office_oxide`, `html-to-markdown-rs`) are
optional, registry-sourced dependencies of `tors-core`, so they ride the next
`cargo publish` normally and stay opt-in for Rust consumers (the feature is
off by default, and publish.yml's crates job verifies the crate with
`--no-default-features --features full`, so its verification build never even
compiles them). The payload crate itself
(`tors-documents`) is `publish = false` in its Cargo.toml: its `tors-core`
dependency is a path dependency, which cargo cannot publish, and PyPI is its
only distribution channel. That line is intentional.

The docs site needs nothing from a release: `docs.yml` builds the static
`docs/*.md` with only the docs dependency group installed (`--no-install-project`),
so no wheel, base or payload, is ever needed for the site to build or deploy.

## Reporting bugs and requesting features

Use [GitHub Issues](https://github.com/AZX-PBC-OSS/tors/issues). For security
vulnerabilities, see [`SECURITY.md`](SECURITY.md) instead: please don't file those as
public issues.

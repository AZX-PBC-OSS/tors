# tors: development convenience targets.
#
# Each target wraps the exact command CONTRIBUTING.md / README.md document (the
# one exception: gen-html-table's command is documented in the header of the
# file it regenerates, src/html_table.rs), so the Makefile cannot drift from
# the docs. `make lint` and `make test` are the ci.yml `lint` / `test` gates;
# `make check` is the full pre-PR gate.

# Route rustc through sccache when it is on PATH: the rustc-equivalent of ccache
# (ccache cannot cache rustc invocations). Measured on this crate: a post-
# `cargo clean` rebuild is fully served from cache (27/27 hits, 2.4s vs 8.3s cold),
# and dependency artifacts are shared across worktrees and target dirs: sccache
# keys on file contents, not paths, so only each worktree's own crate recompiles.
# This is the env form of cargo's `build.rustc-wrapper` setting, which a sibling
# repo documents in its .cargo/config.toml and this machine already sets globally
# in ~/.cargo/config.toml; carrying it here makes the repo behave the same for
# contributors without a global config. CI does NOT use sccache; see the Cache
# cargo step in .github/workflows/ci.yml for why rust-cache wins there.
ifneq ($(shell command -v sccache 2>/dev/null),)
# ?= (not :=) so an explicit RUSTC_WRAPPER in the caller's environment wins;
# the guard keeps the default off for contributors without sccache installed.
export RUSTC_WRAPPER ?= sccache
# sccache cannot cache incremental units (it keys on the non-incremental
# compile), so with incremental compilation on, every local dev/test build
# would silently miss the cache; disabling it makes the cache hits real.
export CARGO_INCREMENTAL := 0
SCCACHE_CACHE_SIZE ?= 5G
export SCCACHE_CACHE_SIZE
endif

.DEFAULT_GOAL := check

.PHONY: check install dev lint check-version test bench fmt deny wasm wasm-test gen-html-table gen-documents fuzz fuzz-quick

# The full CONTRIBUTING.md "Before you open a PR" gate (the standard
# aggregate-target pattern: one `check` target wrapping the whole list).
check: lint test
# Version lockstep across every release-please-managed version surface
# CONTRIBUTING.md's "Never hand-bump any of the files" rule protects: the two
# wheels' pyproject.tomls, the three crates' Cargo.tomls, the WASM npm
# package, its public TypeScript VERSION and its lockfile, the extra's
# `tors-documents==X.Y.*` pin, .release-please-manifest.json, and pyo3 parity
# between the two independent
# Cargo.locks (the base and payload manifests declare pyo3 separately, and
# dependabot updates them as separate cargo directories — a skew would break
# the abi3 symbol contract between the wheels). publish.yml's
# version-lockstep job re-checks the base/payload pyprojects, pin, pyo3 parity,
# and npm surfaces at publish time; this target runs the FULL set at PR time,
# before anything is built, so a hand-bump or a skew dependabot left behind
# fails the pre-PR gate instead of surfacing in the release job. The shared
# extraction spells match (the first `version = ` line, with [package]/[project]
# leading each manifest).
#
# The three JSON surfaces are parsed, not grepped: tors-wasm/js/package-lock.json
# carries the package version twice (top-level `version` and
# `packages[""].version`) and also carries every dependency's version, so a
# line-shaped sed spell cannot say which field it read. Cargo likewise parses the
# standalone TOML manifest (`--no-deps --frozen` performs no fetch, build, or lock
# write); sed would accept malformed TOML whose version line remained intact. A
# parse failure exits non-zero with the parser's cause above the message below.
# The TypeScript constant is the marked line release-please's generic updater
# owns, so the same line-shaped extraction as the other text surfaces is exact.
check-version:
	@set -e; \
	base_py=$$(sed -n 's/^version = "\(.*\)"$$/\1/p' pyproject.toml | head -n1); \
	base_rs=$$(sed -n 's/^version = "\(.*\)"$$/\1/p' Cargo.toml | head -n1); \
	payload_py=$$(sed -n 's/^version = "\(.*\)"$$/\1/p' tors-documents/pyproject.toml | head -n1); \
	payload_rs=$$(sed -n 's/^version = "\(.*\)"$$/\1/p' tors-documents/Cargo.toml | head -n1); \
	wasm_rs=$$(cargo metadata --manifest-path tors-wasm/Cargo.toml --format-version 1 --no-deps --frozen | python3 -c 'import json,sys; print(json.load(sys.stdin)["packages"][0]["version"])') || wasm_rs=; \
	wasm_js=$$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' tors-wasm/js/package.json) || wasm_js=; \
	wasm_ts=$$(sed -n 's/^export const VERSION: string = "\(.*\)";.*x-release-please-version.*$$/\1/p' tors-wasm/js/src/constants.ts | head -n1); \
	npm_lock=$$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' tors-wasm/js/package-lock.json) || npm_lock=; \
	npm_lock_pkg=$$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["packages"][""]["version"])' tors-wasm/js/package-lock.json) || npm_lock_pkg=; \
	pin=$$(sed -n 's/^documents = \["tors-documents==\(.*\)\.\*"\]$$/\1/p' pyproject.toml | head -n1); \
	manifest=$$(sed -n 's/^  "\.": "\(.*\)"$$/\1/p' .release-please-manifest.json); \
	pyo3_root=$$(sed -n '/^name = "pyo3"$$/{n;s/^version = "\(.*\)"$$/\1/p;}' Cargo.lock); \
	pyo3_payload=$$(sed -n '/^name = "pyo3"$$/{n;s/^version = "\(.*\)"$$/\1/p;}' tors-documents/Cargo.lock); \
	if [ -z "$$base_py" ] || [ -z "$$base_rs" ] || [ -z "$$payload_py" ] || \
	   [ -z "$$payload_rs" ] || [ -z "$$wasm_rs" ] || [ -z "$$wasm_js" ] || \
	   [ -z "$$wasm_ts" ] || [ -z "$$npm_lock" ] || [ -z "$$npm_lock_pkg" ] || [ -z "$$pin" ] || \
	   [ -z "$$manifest" ] || [ -z "$$pyo3_root" ] || [ -z "$$pyo3_payload" ]; then \
		echo "version lockstep input missing or unparseable: pyproject.toml=$$base_py Cargo.toml=$$base_rs tors-documents/Cargo.toml=$$payload_rs tors-documents/pyproject.toml=$$payload_py tors-wasm/Cargo.toml=$$wasm_rs tors-wasm/js/package.json=$$wasm_js tors-wasm/js/src/constants.ts=$$wasm_ts tors-wasm/js/package-lock.json version=$$npm_lock packages[''].version=$$npm_lock_pkg pin=$$pin .release-please-manifest.json=$$manifest pyo3 root=$$pyo3_root payload=$$pyo3_payload" >&2; \
		exit 1; \
	fi; \
	if [ "$$base_py" != "$$base_rs" ] || [ "$$base_py" != "$$payload_py" ] || \
	   [ "$$base_py" != "$$payload_rs" ] || [ "$$base_py" != "$$wasm_rs" ] || \
	   [ "$$base_py" != "$$wasm_js" ] || [ "$$base_py" != "$$wasm_ts" ] || \
	   [ "$$base_py" != "$$npm_lock" ] || \
	   [ "$$base_py" != "$$npm_lock_pkg" ] || [ "$$base_py" != "$$manifest" ]; then \
		echo "version lockstep broken: pyproject.toml=$$base_py Cargo.toml=$$base_rs tors-documents/Cargo.toml=$$payload_rs tors-documents/pyproject.toml=$$payload_py tors-wasm/Cargo.toml=$$wasm_rs tors-wasm/js/package.json=$$wasm_js tors-wasm/js/src/constants.ts=$$wasm_ts tors-wasm/js/package-lock.json version=$$npm_lock packages[''].version=$$npm_lock_pkg .release-please-manifest.json=$$manifest" >&2; \
		exit 1; \
	fi; \
	if [ "$$pin" != "$${base_py%.*}" ]; then \
		echo "payload pin drift: pyproject.toml pins tors-documents==$$pin.* but base version is $$base_py" >&2; \
		exit 1; \
	fi; \
	if [ "$$pyo3_root" != "$$pyo3_payload" ]; then \
		echo "pyo3 parity broken: root Cargo.lock has $$pyo3_root, tors-documents/Cargo.lock has $$pyo3_payload" >&2; \
		exit 1; \
	fi; \
	echo "version lockstep ok ($$base_py, pin $$pin.*, pyo3 $$pyo3_root)"

# Setup: build the extension + dev deps (CONTRIBUTING.md "Setup"). The
# documents extra is always synced: the pytest suite's documents gates
# (tests/test_documents_engines.py) run against the tors.documents payload
# (tors-documents/, the uv-workspace member), and a plain `uv sync --locked`
# is exact: it would uninstall the payload and silently skip those gates.
# --group docs for the same exactness reason: the docs group (mkdocs,
# mkdocs-material) is NON-default (pyproject.toml's default-groups is
# ["dev"] only), so without naming it here a plain sync never installs it —
# or EVICTS it, and `make lint`'s mkdocs gate dies on the missing tool (a
# `--no-install-project` sync like ci.yml's ruff step is likewise exact).
# Both workspace members are force-reinstalled: uv's wheel cache does not
# key on Rust sources (the `dev` target's note), so without the flag a
# re-run after a pull keeps BOTH wheels' native code stale — the same trap
# `dev` exists to disarm, one level up.
install:
	uv sync --locked --extra documents --group docs --reinstall-package tors \
		--reinstall-package tors-documents

# Rebuild the extension after Rust edits. uv's wheel cache does not key on
# Rust sources, so a bare `uv sync` would leave pytest importing the stale
# .so — for BOTH workspace members (the same trap twice over: the
# documents payload's editable install binds
# tors-documents/python/tors_documents/_tors_documents.abi3.so straight
# out of the source tree, and `--reinstall-package tors` alone never
# touches it — verified 2026-09-17: a marker string changed in
# tors-documents/src/lib.rs was still served stale after `make dev`, and
# `uv cache clean tors` does not help either, it cleans the other wheel's
# cache lane only).
#
# The find FIRST removes any non-abi3 extension shadows from python/tors/ (an
# early non-abi3 `maturin develop` leaves _tors.cpython-*.so files there, and
# CPython's extension-suffix order ranks a version-specific .so AHEAD of the
# abi3 one, the dev-loop landmine tests/conftest.py fails loudly on): after
# `make dev` exactly one fresh _tors.abi3.so remains, and plain `pytest`
# (without the preload runner) binds it. The SECOND find extends the same
# hygiene to the payload tree: a stale _tors_documents.abi3.so (or a
# non-abi3 shadow of it) must not survive into the sync — deleting it makes
# the rebuild loud (the reinstall regenerates it, or the import fails, never
# stale bytes served silently). --reinstall-package tors-documents forces
# the payload wheel's rebuild for the same reason tors' is forced (the
# version does not change when Rust sources do; cargo's own incremental
# state in the target dir keeps the forced rebuild a no-op when nothing
# changed). --extra documents: same reason as `install`: the payload must
# stay installed for the documents gates.
dev:
	-find python/tors -maxdepth 1 -name '_tors*.so' ! -name '_tors.abi3.so' -delete
	-find tors-documents/python -name '*.so' -delete
	uv sync --locked --extra documents --group docs --reinstall-package tors \
		--reinstall-package tors-documents

# The ci.yml lint job, verbatim: fmt gate (root workspace AND the three
# standalone crates (tors-documents, fuzz, tors-wasm) — none is a workspace
# member, so root cargo fmt never sees them; without those lines the fuzz
# targets rot silently, truncate_ellipsis.rs had already drifted), the four
# cargo deny checks shared verbatim with make deny (the CARGO_DENY_CHECKS
# block defined beside it below; the parity guard in
# tests/test_development_gates.py pins the two sides to ci.yml's lint job;
# requires cargo-deny on PATH, installed with `cargo install cargo-deny --locked`),
# clippy across the shipped aggregate and manifest configurations
# (pyo3's cfg flags differ between them, and each feature-gated surface is
# code the other configs never compile: `full,python` is the base wheel's
# Rust surface with the binding layer, `full,documents` the payload's, and
# `redaction,utf16` the lean WASM-safe graph; the full documents passes cover
# the payload's renderer-free shape and add `pdf-render-tests` for the
# render-anchored pdf_impl oracles, while the documents-only pass checks the
# engines without the base library; a dev-dependency edge would make the MSRV
# test lane unresolvable), standalone `fold` clippy, per-surface feature
# compile and dependency-tree boundaries, the lean graph's crate and clock
# invariants, clippy over the fuzz crate's targets (the two pdf_oxide-excluded
# harnesses are deliberately absent from every run list, so this keeps them
# building and lint-clean against tors-core), and ruff over the Python side
# (tests/, tools/, python/; config in pyproject.toml, the dev-group ruff runs it).
lint: check-version
	cargo fmt --check
	cargo fmt --check --manifest-path tors-documents/Cargo.toml
	cargo fmt --check --manifest-path fuzz/Cargo.toml
	cargo fmt --check --manifest-path tors-wasm/Cargo.toml
	cargo clippy --locked --all-targets -- -D warnings
	cargo clippy --locked --all-targets --no-default-features --features full,python -- -D warnings
	cargo clippy --locked --all-targets --no-default-features --features full,documents -- -D warnings
	cargo clippy --locked --all-targets --no-default-features --features full,documents,pdf-render-tests -- -D warnings
	cargo clippy --locked --all-targets --no-default-features --features documents -- -D warnings
	cargo clippy --locked --all-targets --manifest-path tors-documents/Cargo.toml -- -D warnings
	cargo clippy --locked --all-targets --manifest-path tors-wasm/Cargo.toml -- -D warnings
	# The lean WASM-safe graph (Cargo.toml's `redaction,utf16`): the pure-Rust
	# redaction + UTF-16 cores must compile and lint with none of the crates
	# that make a build host- or Python-bound. `-e normal` scopes the proof to
	# the shipped library graph (dev-only edges excluded), and the grep keeps
	# the lean modules off the wall clock (wasm has no ambient source for it) —
	# the file list is exactly what the lean graph compiles, so it moves with
	# lib.rs's gating.
	cargo clippy --locked --all-targets --no-default-features --features redaction,utf16 -- -D warnings
	cargo clippy --locked --all-targets --no-default-features --features fold -- -D warnings
	cargo clippy --locked --all-targets --manifest-path fuzz/Cargo.toml -- -D warnings
	bash -c 'set -e; tree=$$(cargo tree --locked --no-default-features --features redaction,utf16 -e normal --prefix none); ! printf "%s\n" "$$tree" | grep -Eq "^(pyo3|rand|getrandom|jsonschema|fancy-regex|regex|jiff|legible|url|data-url|imagesize|unicode-normalization|pdf_oxide|anydoc|office_oxide|html-to-markdown-rs|html5ever|flate2|cfb|crc32fast|ryu-js) "'
	# The same crate-name invariant over `tors-wasm`'s OWN normal graph. It
	# needs its own call: the crate is deliberately not a workspace member
	# (tors-wasm/Cargo.toml's header), so the root graph above cannot see the
	# dependency edges the shipped WASM module is built from, and `cargo deny`
	# has no crate deny-list to name-check them either. That graph ships the
	# folding feature, so `unicode-normalization` is expected there — held at
	# UCD 17.0.0 (`=0.1.25`, the version the other three locks resolve) — while
	# every host-, Python-, regex-, and document-bound crate stays forbidden.
	#
	# `ryu-js` is on both lists for the same reason `cfb`/`crc32fast`/`data-url`/
	# `imagesize` are: it is owned by the `json` feature (the RFC 8785 number
	# formatter) while the others are `documents`-only (the .msg container/CRC
	# crates, the HTML data-URL parser, and the header-only image prober), so
	# finding any of them in either lean graph means a feature edge widened
	# behind the gating that keeps this surface WASM-safe and small.
	bash -c 'set -e; tree=$$(cargo tree --locked --manifest-path tors-wasm/Cargo.toml -e normal --prefix none); ! printf "%s\n" "$$tree" | grep -Eq "^(pyo3|rand|getrandom|jsonschema|fancy-regex|regex|jiff|legible|url|data-url|imagesize|pdf_oxide|anydoc|office_oxide|html-to-markdown-rs|html5ever|flate2|cfb|crc32fast|ryu-js) "; printf "%s\n" "$$tree" | grep -Eq "^unicode-normalization v0\.1\.25$$"'
	# The per-surface features each compile standalone and stay inside their
	# dependency cluster: `fold` builds the complete folding API on
	# unicode-normalization alone (the held UCD 17.0.0 pin), the regex-free
	# surfaces exclude the JSON/regex/Python clusters, `phonetic` excludes the
	# JSON/Python/document clusters while pulling `rphonetic`'s transitive
	# `regex`, and representative positive crates prove each tree was resolved
	# for the named feature.
	bash -c 'set -e; \
	for f in encoding search regex phonetic random hashing json diff fuzzy grounding normalize chunk chunk-quality retrieval; do \
		cargo check --locked --no-default-features --features "$$f" > /dev/null; \
	done; \
	tree_of() { cargo tree --locked --no-default-features --features "$$1" -e normal --prefix none; }; \
	fold_tree=$$(tree_of fold); \
	! printf "%s\n" "$$fold_tree" | grep -Eq "^(memchr|anstyle-parse|sha2|const-hex|aho-corasick|pyo3|rand|getrandom|jsonschema|fancy-regex|regex|jiff|legible|url|data-url|imagesize|pdf_oxide|anydoc|office_oxide|html-to-markdown-rs|html5ever|flate2|cfb|crc32fast|ryu-js) "; \
	printf "%s\n" "$$fold_tree" | grep -Eq "^unicode-normalization v0\.1\.25$$"; \
	for f in encoding search random hashing diff fuzzy grounding normalize chunk chunk-quality retrieval; do \
		feature_tree=$$(tree_of "$$f"); \
		! printf "%s\n" "$$feature_tree" | grep -Eq "^(jsonschema|serde_json|jiff|ryu-js|regex|fancy-regex|pyo3|pdf_oxide|anydoc|office_oxide|html-to-markdown-rs|html5ever|legible|flate2|cfb|crc32fast|unicode-properties|quick-xml|data-url|imagesize) "; \
	done; \
	phonetic_tree=$$(tree_of phonetic); \
	! printf "%s\n" "$$phonetic_tree" | grep -Eq "^(jsonschema|serde_json|jiff|ryu-js|fancy-regex|pyo3|pdf_oxide|anydoc|office_oxide|html-to-markdown-rs|html5ever|legible|flate2|cfb|crc32fast|unicode-properties|quick-xml|data-url|imagesize) "; \
	tree_of encoding | grep -Eq "^encoding_rs "; \
	tree_of search | grep -Eq "^aho-corasick "; \
	tree_of phonetic | grep -Eq "^rphonetic "; \
	tree_of random | grep -Eq "^rand "; \
	tree_of hashing | grep -Eq "^rs_merkle "; \
	tree_of diff | grep -Eq "^similar "; \
	tree_of grounding | grep -Eq "^unicode-normalization "; \
	tree_of normalize | grep -Eq "^unicode-normalization "; \
	tree_of chunk | grep -Eq "^fastcdc "; \
	tree_of retrieval | grep -Eq "^rust-stemmers "; \
	tree_of chunk-quality | grep -Eq "^twox-hash "; \
	json_tree=$$(tree_of json); \
	printf "%s\n" "$$json_tree" | grep -Eq "^jsonschema "; \
	printf "%s\n" "$$json_tree" | grep -Eq "^regex "; \
	! printf "%s\n" "$$json_tree" | grep -Eq "^pyo3 "; \
	regex_tree=$$(tree_of regex); \
	printf "%s\n" "$$regex_tree" | grep -Eq "^regex "; \
	! printf "%s\n" "$$regex_tree" | grep -Eq "^(jsonschema|pyo3) "'
	@set -e; \
	set -- src/char_class_impl.rs src/pii_impl.rs src/secret_impl.rs src/scrub_impl.rs src/scrub_impl/serialized_headers.rs src/utf16_impl.rs src/redactor_impl.rs src/redactor_error.rs src/limit_impl.rs src/key_matcher_impl.rs src/fold_impl.rs src/fold_table.rs src/casefold_table.rs src/controls_impl.rs src/url_scan_impl.rs; \
	for f in "$$@"; do \
		if [ ! -f "$$f" ] || [ ! -r "$$f" ]; then \
			echo "lean module missing or unreadable: $$f" >&2; \
			exit 1; \
		fi; \
	done; \
	rc=0; \
	grep -En '(Instant|SystemTime)' "$$@" || rc=$$?; \
	case "$$rc" in \
		0) echo "the lean redaction,utf16 modules must not use the wall clock" >&2; exit 1 ;; \
		1) ;; \
		*) echo "wall-clock grep failed with status $$rc" >&2; exit "$$rc" ;; \
	esac
	# The licensing gate, shared verbatim with make deny (the
	# CARGO_DENY_CHECKS block below): ci.yml's lint job runs these same four
	# passes, so a lockfile that fails them fails the PR here too.
	$(CARGO_DENY_CHECKS)
	uv run --no-sync ruff check .
	# The rustdoc gate: rustdoc's own lints (broken intra-doc links, links
	# to private items, bare URLs) fail the build like any other lint.
	# --no-default-features --features full: the published pure-Rust library
	# surface without libpython; --no-deps keeps the cost to this crate's doc
	# comments.
	# Coverage boundary: the documents-feature modules (documents_impl,
	# pdf_impl, gfm_strip_impl, msg_impl) compile only under --features
	# documents, so their doc links are NOT gated here. Widening this needs
	# those four swept first.
	RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features --features full --locked
	# The docs gate: the site builds strict (a broken nav entry or bad
	# link fails the PR instead of red main's deploy after merge; the
	# deploy itself stays the docs workflow's, main-push-only).
	uv run --no-sync mkdocs build --strict --site-dir /tmp/tors-docs-site
	# The typed-surface gate: strict pyright over the pure-Python public
	# modules (python/tors/_types.py, python/tors/redactor.py), the stubs,
	# and the consumer scratch (pyrightconfig.json); uvx pins the version
	# the config is verified against, so the gate is deterministic.
	uvx pyright@1.1.414

# Rust unit tests (extension-module off: it doesn't link libpython) in the
# shipped feature configurations and the render-test configuration:
# `full,python` is the base wheel's Rust
# surface, `full,documents` the payload's renderer-free engine surface
# (routing table, separator pin, classify semantics), and
# `full,documents,pdf-render-tests` the same surface plus the renderer the
# render-anchored `pdf_impl` oracles need (Cargo.toml's feature comment);
# plus the payload binding's ownership tests and
# the lean WASM-safe `redaction,utf16` graph unit tests, which are the ones a
# wasm consumer's build actually carries — and the pytest suite. Depends on
# `dev` so pytest always imports the
# extension built from the current tree, never a stale wheel. NOTE: unlike
# ci.yml's matrix legs (which deselect the timing lane and run it in ONE
# dedicated 3.12 step), this target runs EVERYTHING, the timing measurement
# cells included, because a local `make test` is the full pre-PR gate; the
# lane split exists to stop CI paying the slow, load-sensitive cells on
# every matrix leg, not to thin the local run.
#
# Runner: cargo-nextest when it is on PATH (the same guard idiom as the
# sccache block above), plain `cargo test` otherwise — a contributor without
# cargo-nextest is never broken. nextest's one gap vs cargo test is doctests,
# which this crate has exactly one of and that one is `rust,ignore`
# (src/json_repair/parser.rs), so nothing is lost by the swap. The runner's
# policy (fail-fast off, the slow-test budget) lives in .config/nextest.toml,
# which cargo test silently ignores.
ifneq ($(shell command -v cargo-nextest 2>/dev/null),)
CARGO_TEST := cargo nextest run
else
CARGO_TEST := cargo test
endif

test: dev
	$(CARGO_TEST) --locked --no-default-features --features full,python
	$(CARGO_TEST) --locked --no-default-features --features full,documents
	$(CARGO_TEST) --locked --no-default-features --features full,documents,pdf-render-tests
	$(CARGO_TEST) --locked --manifest-path tors-documents/Cargo.toml
	$(CARGO_TEST) --locked --lib --no-default-features --features redaction,utf16
	uv run --no-sync pytest -q

# Run the criterion suite (CI only compiles it, with --no-run).
# `full` covers the base benches and `documents` adds the document-engine
# benches (`page_furniture`, `documents_vtt`, `documents_images`, `html`), so
# both features are required to compile the whole bench set.
bench:
	cargo bench --locked --no-default-features --features full,documents

# Fix formatting across all four manifests (`lint` checks all four).
fmt:
	cargo fmt
	cargo fmt --manifest-path tors-documents/Cargo.toml
	cargo fmt --manifest-path fuzz/Cargo.toml
	cargo fmt --manifest-path tors-wasm/Cargo.toml

# The licensing gate (the ci.yml lint job's four Cargo deny steps): the
# permissive-only license allowlist, and the advisory, ban, and source
# policies live in deny.toml. ALL FOUR lockfiles are gated: tors-documents
# resolves its own independent Cargo.lock (not a workspace member; its
# Cargo.toml's header) whose package set is not a subset of the root
# lock's (deny.toml's [graph] comment), so the payload manifest gets its
# own pass; fuzz/ likewise resolves its own fuzz/Cargo.lock (the
# libFuzzer tree's advisories), and tors-wasm/ its own lock for the graph it
# ships to npm consumers; no other pass reads either.
# Requires cargo-deny on PATH
# (`cargo install cargo-deny --locked`, ~1min).
#
# The four invocations live in one CARGO_DENY_CHECKS define block shared
# verbatim by this target and `make lint` (make expands each line into its
# own recipe line and shell, so a failing pass stops the target, and a
# missing cargo-deny binary fails loudly instead of being skipped). The
# flags spell ci.yml's cargo-deny-action `arguments` input exactly so each
# local pass resolves the same graph CI resolves and the parity guard in
# tests/test_development_gates.py can compare the two verbatim: --locked
# fails on a stale lockfile instead of silently rewriting it, and
# --all-features carries the all-features resolution on the command line
# (deny.toml's [graph] all-features = true asks for the same resolution,
# but spelled here the gate cannot quietly lose it if that default moves).
define CARGO_DENY_CHECKS
cargo deny --all-features --locked check licenses advisories bans sources
cargo deny --all-features --locked --manifest-path tors-documents/Cargo.toml check licenses advisories bans sources
cargo deny --all-features --locked --manifest-path fuzz/Cargo.toml check licenses advisories bans sources
cargo deny --all-features --locked --manifest-path tors-wasm/Cargo.toml check licenses advisories bans sources
endef

deny:
	$(CARGO_DENY_CHECKS)

# The WASM lane. `wasm` is the single build command (the release profile and
# its wasm-opt flags live in tors-wasm/Cargo.toml); requires wasm-pack on PATH
# (`cargo install wasm-pack --locked`) and the wasm32-unknown-unknown target
# (`rustup target add wasm32-unknown-unknown`). The first build downloads the
# wasm-bindgen CLI and binaryen, and `wasm-test`'s `npm ci` needs the registry:
# this lane is not offline-capable.
wasm:
	wasm-pack build tors-wasm --target nodejs --out-dir js/pkg --release

# The ci.yml `wasm-node` job, verbatim: the host cargo test over the
# pure-Rust cores (no WASM runtime needed), the release build, then the npm
# package's own check/build/test; the order matters, because the packaging
# tests load dist/, which `npm run build` bundles from pkg/. `npm ci` enforces the
# dependency/lock agreement; the lockfile's two release-version fields are
# check-version's gate (and CI reaches this lane only after lint passes).
# The one CI leg this cannot reproduce is the declared-Node-floor rerun of
# `npm test`: it needs a Node 22 binary, which is the developer's to install
# (CI takes it from setup-node), so a green run here proves the suite on this
# host's Node only.
wasm-test:
	cargo test --locked --manifest-path tors-wasm/Cargo.toml
	$(MAKE) wasm
	cd tors-wasm/js && npm ci && npm run check && npm run build && npm test

# Regenerate src/html_table.rs from the RUNNING interpreter's html module
# (tools/gen_html_table.py; the provenance line lives in the generated header).
# cargo fmt after: rustfmt's array reflow is the file's canonical formatting
# (the generator emits a stable unpacked form that fmt then packs). If the
# regenerated counts differ from the header's pinned numbers, the crate-side
# length-pin test (src/html_impl.rs) fails; update it in the same change as
# this regeneration.
gen-html-table:
	uv run --no-sync python tools/gen_html_table.py
	cargo fmt

# cargo-fuzz (libFuzzer): raw adversarial byte/string input straight into the
# *_impl.rs cores, no pyo3 boundary: a different bug class than the
# hypothesis-based Python tests (panics, cross-function invariant breaks) over
# an input space they don't shape. Requires nightly (`rustup install nightly`)
# and `cargo install cargo-fuzz --locked`; the fuzz/ crate is intentionally
# NOT a workspace member (see fuzz/Cargo.toml's own header), so it never
# affects `cargo build`/`cargo test` at the repo root. `fuzz-quick` is the
# 30s-per-target smoke run suitable before a PR; a real fuzzing campaign
# (hours, one target, targeted at a specific area of suspicion) is
# `cargo +nightly fuzz run <target>` run directly, not through this target.
# The wired-in list, kept identical to ci.yml's fuzz-smoke loop and
# fuzz.yml's weekly pass; the two CI loops had drifted from this one
# (truncate_ellipsis, controls, json_repair were Makefile-only).
#
# gfm_strip joined the run lists 2026-09-09: the byte-counted fence
# indent trim in strip_fence_content sliced inside a multi-byte
# whitespace char when the budget ran out mid-char ("start byte index 3
# is not a char boundary; it is inside U+0085", fuzz-found from an
# accumulated corpus). Fixed by consuming only WHOLE whitespace chars
# (unit-pinned + both crash artifacts re-run clean + a 120s/1.37M-run
# smoke clean).
#
# unescaped joined with the escape-parity scan surface: the
# contains_unescaped/find_unescaped core over backslash-dense folded
# bytes, differential-pinned against a naive parity walk in the target.
#
# json_is_valid joined with the RFC 8259 validity scanner:
# raw arbitrary bytes into the hand-rolled iterative parser (no oracle in
# this crate to differential against — the orjson-facing equality is the
# Python suite's), pinning "never panics" over the SWAR plain-run skip,
# the fixed container bitset, and the UTF-8/escape index arithmetic, plus
# the structural whitespace invariant (trailing JSON whitespace never
# changes the answer).
#
# documents_markdown and documents_inspect stay deliberately ABSENT from
# the run lists: both are built and committed (fuzz/Cargo.toml [[bin]],
# with the `documents` feature on in the fuzz crate's tors dep so the
# surfaces compile), but both SIGSEGV on an UPSTREAM bug, and a
# known-crashing target in the always-run lists is a time bomb, not a
# regression net:
#
# pdf_oxide 0.3.78's parser::parse_object/parse_array mutual recursion
# has no depth cap, so a ~30k-deep array in a PDF the Auto router must
# parse (the Root's value, /Kids) overflows the stack (reproduced
# 2026-09-09: ASan stack-overflow, ~500-frame parse_object/parse_array
# alternation). documents_inspect covers the inspection surfaces
# (html_title, html_extract, document_structure, page_geometry,
# page_layout, page_tables, page_images, page_text_chars, pdf_page_labels,
# pdf_page_count, pdf_security, pdf_classify, pdf_link_uris, pdf_outlines,
# pdf_form_fields), twelve of which parse PDF bytes
# through that same uncapped pdf_oxide parser (document_structure refuses PDF
# outright and is parked alongside the rest). Both targets stay built
# and committed as repro harnesses (documents_markdown also
# differential-checks the per-page markdown join against the
# whole-document conversion, and the per-page text against
# `extract`'s) and join the run lists when pdf_oxide ships
# a recursion cap.
#
# The nine never-wired targets joined the run lists 2026-10-29:
# chunk-budget, chunk-text, detect-encoding, first-invalid-charset,
# grounding, ground_sentences, grounding_coverage, near_dup, uuid-text
# had been committed and compiled all along but ran nowhere — zero
# build/run verification is how truncate_ellipsis-class rot happens.
# near_dup is safe to run (pure-Rust corpus ops, no documents surface
# behind it); none of the nine routes through pdf_oxide.
#
# fold and redactor joined with the evasion-folding core and the compiled
# redaction engine: fold pins the offset map (non-decreasing, in-bounds, one
# entry per folded character) and the exact max_chars budget, redactor pins
# the compiled spec's span/report/identity contract plus checked max_spans
# over generated `RuleSpec`s of every kind. Both are pure-Rust `_impl` cores
# with no documents surface behind them.
#
# compiled_regex joined with the caller-supplied pattern surface: it pins the
# span invariants (ascending, in bounds), the search/is_match agreement with
# the span walk, the `start` offset only removing matches, and replace_all as
# the independent splice of the reported spans with its Cow identity intact.
#
# xlsx_temporal joined with the XLSX temporal decoder: a pure target over the
# ECMA-376 §18.8.31 number-format classifier, built-in/declared format
# resolution, and the 1900/1904 serial math, with no ZIP container in the
# loop (curated seeds under fuzz/seeds/xlsx_temporal/ reach the format tokens
# and boundary serials immediately). documents_nonpdf carries the same
# temporal and text-bound invariants through the real document_structure
# path.
#
# All targets run under cargo-fuzz's `-O` flag so Cargo's `[profile.release]`
# in `fuzz/Cargo.toml` governs debug assertions and overflow checks per package
# in one shared build profile: `tors-core` and every other crate keep
# `debug-assertions = true` and `overflow-checks = true`, while
# `[profile.release.package.office_oxide]` disables them only for
# `office_oxide` 0.1.17, whose `pptx::slide::skip_to_end_of`
# (src/pptx/slide.rs:978) decrements a u32 depth for every End event without a
# nonzero guard and aborts via libfuzzer-sys's panic hook on malformed slide
# XML before the parse thread can return an engine error. Passing `-O` avoids
# cargo-fuzz's global `-Cdebug-assertions` RUSTFLAGS injection while keeping
# ASan, every Rust `assert!`, and `tors-core` debug/overflow checks active.
#
# documents_msg joined with the .msg (OLE2/MAPI) container engine and its
# MS-OXRTFCP decompressor: every container surface is driven with an explicit
# format="msg" (never a sniffed answer, so pdf_oxide stays unreachable) and
# arbitrary bytes go straight into the bounded LZFu/MELA lane. Its tracked
# seeds (fuzz/seeds/documents_msg/) are what make a short pass reach a valid
# CFB directory instead of only the refusal paths.
#
# decode-auto joined with `tors.decode_auto`'s tier ladder: it pins that the
# strict and replace modes resolve the same tier and label, that a strict
# error's span stays inside the input, and that valid UTF-8 always takes the
# UTF-8 tier whatever the tld hint says.
#
# jcs joined with the RFC 8785 canonical emitter (`tors::jcs_impl`): arbitrary
# bit-level floats (non-finite included), unsafe integers, duplicate keys,
# nested containers, and the whole escape table against the three-sink
# agreement (`canonical_string`/`canonical_bytes`/`digest_hex`), the canonical
# form's validity for a real JSON parser, and idempotency. Its tracked seeds
# (fuzz/seeds/jcs/) are ordinary JSON documents (the RFC 8785 Appendix B
# numbers, the UTF-16 key-order traps, the escape table, nested containers, and
# unnormalized text), so a short pass starts from the vectors rather than
# only from random shapes.
#
# fuzzy_align_tokens joined with the token-alignment core: span/score/op
# invariants (span in bounds and at most twice the query, score in (0, 1],
# op-cost sum parity with Stage 1, include_ops lane parity) over a one-
# token-per-line text grammar. Curated seeds under fuzz/seeds/fuzzy_align_tokens/
# are re-verified at startup and cover exact matches, OCR typos, boundary
# mismatches, multi-byte tokens, empty sequences, > 64-char banded-DP
# tokens, and a zero deadline.
#
# chunk_markdown joined with the section-aware Markdown chunker: arbitrary
# Markdown text over budget shapes derived from each input, with curated
# seeds under fuzz/seeds/chunk_markdown/ covering ATX stacks, fenced code
# blocks, GFM pipe tables, and Unicode prose.
#
# page_furniture joined with the cross-page running header and footer core
# (`tors::documents_impl::detect_page_furniture` and `strip`): the target
# checks totality, determinism, exact byte and Unicode scalar spans, pattern
# and line consistency, and strip parity against a reverse-slice oracle on
# arbitrary page text. Its tracked seeds (fuzz/seeds/page_furniture/) cover
# exact headers, progressing numeric and Roman folios, multi-document folio
# restarts, odd/even parity, overflow digit runs, non-BMP text, and financial
# and outline false-positive traps.
#
# documents_vtt joined with the native WebVTT/SRT transcript parser: arbitrary
# bytes drive sniff/sniff_reader parity, explicit vtt/srt and sniffed auto
# routes across to_markdown, to_text, and document_structure, with curated
# seeds under fuzz/seeds/documents_vtt/ covering BOMs, CR/LF endings, one-cue
# SRT, malformed timings, nested voices/ruby, entities, NOTE/STYLE/REGION,
# CP1252, YouTube rolling markup, and over-depth nesting. Its documented
# non-panic/invariant contract runs through the same shared VTT assertions as
# documents_nonpdf's framed transcript seeds.
#
# html_links and html_main_content joined with the zero-DOM streaming link
# extractor and the bounded main-content extraction path: panic-freedom,
# determinism, entry/text/field bounds, allowed-scheme URL resolution and
# truncation fail-closed invariants, raw-title parity with html_title, and
# every preflight ceiling failing closed. Curated seeds under
# fuzz/seeds/html_links/ and fuzz/seeds/html_main_content/ replay ordinary
# HTML pages covering those shapes.
#
# documents_images_ooxml and documents_images_html joined with the bounded
# OOXML/HTML embedded-image extractor: explicit-format calls only (never
# format=None, keeping upstream pdf_oxide unreachable), tight placement/
# per-source/total caps in both include_bytes modes, determinism, sequential
# indices, independent sha256 oracle checks, metadata parity, and HTML
# image/* media types. Curated seeds under
# fuzz/seeds/documents_images_ooxml/ and fuzz/seeds/documents_images_html/
# carry minimal DOCX/PPTX/XLSX packages with all seven raster plus three
# vector image formats, WPT data: URLs, quoted HTML attributes, and truncated
# header fixtures.
FUZZ_TARGETS := decode_utf8 decode_utf16 b64_decode canon html_unescape fence chunk_hierarchical normalize search segmentation diff grounded phonetic bm25 tfidf rank_fusion truncate_ellipsis controls scrub_log_text json_repair gfm_strip unescaped hash minhash random pii pii_escape_grammar chunk_separator_shapes json_schema_graph json_is_valid secrets lsh score_fusion weighted_minhash json_repair_streaming chunk-budget chunk-text detect-encoding decode-auto first-invalid-charset grounding ground_sentences grounding_coverage near_dup uuid-text fold redactor pipeline chunk_cdc chunk_quality merkle forms fuzzy documents_nonpdf xlsx_temporal documents_msg documents_vtt strip_html_tags compiled_regex jcs fuzzy_align_tokens chunk_markdown page_furniture html_links html_main_content documents_images_ooxml documents_images_html

# Every fuzz run reads the target's gitignored writable corpus dir first
# (libFuzzer writes newly discovered units only there) and, when the target
# has one, the tracked read-only seed dir second: the curated seeds are what
# make a short pass reach an exact 36-byte UUID, ISO date, or IPv4 shape an
# unseeded campaign cannot synthesize (CONTRIBUTING.md's `## Fuzzing`).
FUZZ_CORPUS_INIT := mkdir -p fuzz/corpus/$$t; seeds=""; \
	if [ -d fuzz/seeds/$$t ]; then seeds="fuzz/seeds/$$t"; fi;

fuzz-quick:
	@for t in $(FUZZ_TARGETS); do \
		echo "=== $$t (30s) ==="; \
		$(FUZZ_CORPUS_INIT) \
		cargo +nightly fuzz run -O $$t fuzz/corpus/$$t $$seeds -- -max_total_time=30 -close_fd_mask=3 || exit 1; \
	done

fuzz:
	@for t in $(FUZZ_TARGETS); do \
		echo "=== $$t ==="; \
		$(FUZZ_CORPUS_INIT) \
		cargo +nightly fuzz run -O $$t fuzz/corpus/$$t $$seeds || exit 1; \
	done

# Regenerate the deterministic document corpus (tests/corpus/): the five
# real-format files (md/rtf/docx/xlsx/pdf) are byte-deterministic, so this
# is idempotent: tests/test_documents.py pins the committed files to the
# generator's output and fails loudly if the two ever drift apart.
gen-documents:
	uv run --no-sync python -c "import sys; sys.path.insert(0, 'tests'); import documents; documents.write_corpus()"

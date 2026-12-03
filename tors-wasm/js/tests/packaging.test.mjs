/**
 * What the published package promises beyond the functions themselves: it imports
 * without loading WebAssembly, it refuses a runtime it cannot run on, its version is
 * the module's, and the module it ships is the one inside the committed size budget.
 *
 * These are the properties a consumer relies on before the first call — and the ones no
 * functional test in `builtins.test.mjs` can see, because a package that loaded its
 * module on import would still scrub correctly. Run it against the built package:
 *
 * ```sh
 * wasm-pack build tors-wasm --target nodejs --out-dir js/pkg --release
 * npm --prefix tors-wasm/js run build && npm --prefix tors-wasm/js test
 * ```
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, cpSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";

import { TorsError, VERSION } from "@azx-pbc/tors";


/** The package root this suite belongs to. */
const PACKAGE = join(import.meta.dirname, "..");

/** The built tree the manifest publishes. */
const DIST = join(PACKAGE, "dist");

/** The manifest and the committed size budget, read from the package. */
const MANIFEST = JSON.parse(readFileSync(join(PACKAGE, "package.json"), "utf8"));
const BUDGET = JSON.parse(readFileSync(join(PACKAGE, "wasm-size-budget.json"), "utf8"));

/** Runs `check` against a copy of `dist/` with its compiled module directory removed. */
async function withoutModule(check) {
  const root = mkdtempSync(join(tmpdir(), "tors-unbuilt-"));
  try {
    cpSync(DIST, join(root, "dist"), { recursive: true });
    rmSync(join(root, "dist", "pkg"), { recursive: true, force: true });
    return await check(await import(pathToFileURL(join(root, "dist", "index.js")).href));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test("importing the package and reading its constants loads no WebAssembly", async () => {
  await withoutModule((pkg) => {
    // A package with no module at all is the proof: an eager loader would have thrown
    // here, and a constant read would have been the thing that loaded it.
    assert.equal(pkg.VERSION, VERSION);
    assert.deepEqual(pkg.PII_RULES_DEFAULT, ["contact_email", "contact_phone", "api_keys"]);
    assert.equal(pkg.PII_DEFAULT_SALT, "tors/scrub_pii/v1");

    // The copy is its own module graph, so its refusal is its own `TorsError` class.
    const error = (() => {
      try {
        pkg.scrubLogText("text");
      } catch (raised) {
        return raised;
      }
      return assert.fail("a package with no compiled module scrubbed text");
    })();
    assert.ok(error instanceof pkg.TorsError, `expected the package's TorsError, got ${error?.name}`);
    assert.equal(error.code, "wasm_unavailable");
    assert.match(error.message, /tors_wasm\.cjs/, "the message names the artefact that is missing");
    assert.match(error.message, /external/, "a resolution failure carries the bundler hint");
    assert.match(
      error.message,
      /npm --prefix tors-wasm\/js run build/,
      "the source-checkout repair works from the repository root",
    );
    assert.ok(error.cause !== undefined, "the runtime's own failure is kept as the cause");
  });
});

test("the browser, edge and worker conditions resolve the unsupported-runtime stub", async () => {
  // Resolve through the manifest's own `exports`: each condition must win over
  // Node's always-active `node` condition and produce the structured refusal.
  for (const condition of ["browser", "edge-light", "worker"]) {
    const run = spawnSync(
      process.execPath,
      [
        `--conditions=${condition}`,
        "--input-type=module",
        "-e",
        'import("@azx-pbc/tors").then(() => console.log(JSON.stringify({ imported: true })), (error) => ' +
          'console.log(JSON.stringify({ name: error.name, code: error.code, message: error.message })));',
      ],
      { cwd: PACKAGE, encoding: "utf8", timeout: 10_000 },
    );
    assert.equal(run.error, undefined, `the child import did not complete: ${run.error?.message}`);
    assert.equal(run.status, 0, run.stderr);
    const answer = JSON.parse(run.stdout);
    assert.equal(
      answer.imported,
      undefined,
      `the ${condition} stub imported without refusing its runtime`,
    );
    assert.equal(answer.name, "TorsError");
    assert.equal(answer.code, "unsupported_runtime");
    assert.match(answer.message, /Node or Bun/, "the message names the runtimes that work");
  }

  // Imported in-process too, because the class a caller's `instanceof` names is the
  // one this module raises, not a look-alike error.
  const raised = await import(pathToFileURL(join(DIST, "browser.js")).href).then(
    () => assert.fail("the browser stub imported without refusing its runtime"),
    (error) => error,
  );
  assert.ok(raised instanceof TorsError, "the stub raises the package's own TorsError");
  assert.equal(raised.code, "unsupported_runtime");

  // A dynamic import cannot detect a missing named binding: evaluation throws before
  // the caller reads the namespace. Link every real public runtime name statically.
  // Referencing the names also stops Bun's eval transform from eliding unused imports.
  const names = Object.keys(await import("@azx-pbc/tors")).sort();
  const linked = spawnSync(
    process.execPath,
    [
      "--conditions=browser",
      "--input-type=module",
      "-e",
      `import { ${names.join(", ")} } from "@azx-pbc/tors"; console.log(${names.join(", ")});`,
    ],
    { cwd: PACKAGE, encoding: "utf8", timeout: 10_000 },
  );
  assert.equal(linked.error, undefined, `the linked import did not finish: ${linked.error?.message}`);
  const output = `${linked.stdout}\n${linked.stderr}`;
  assert.notEqual(linked.status, 0, "the statically linked browser import was accepted");
  assert.match(output, /TorsError/);
  assert.match(output, /unsupported_runtime/);
  assert.doesNotMatch(output, /SyntaxError|export.*not found/i, "every public name is linked");
});

test("the public version function answers the compiled module's version", async () => {
  const pkg = await import("@azx-pbc/tors");
  assert.equal(typeof pkg.version, "function", "consumers can call version()");
  assert.equal(pkg.version(), VERSION);
});

test("the version the package states is the version the module was built from", () => {
  assert.equal(VERSION, MANIFEST.version, "the constant matches the manifest");
  assert.match(VERSION, /^\d+\.\d+\.\d+$/, "release-please bumps a semver line");

  const module = createRequire(import.meta.url)("../dist/pkg/tors_wasm.cjs");
  assert.equal(module.version(), MANIFEST.version, "the module matches the manifest");
});

test("the published module is the build output and is inside its size budget", () => {
  const published = readFileSync(join(PACKAGE, BUDGET.artifact));
  const built = readFileSync(join(PACKAGE, "pkg", "tors_wasm_bg.wasm"));

  assert.ok(
    published.equals(built),
    `${BUDGET.artifact} is not the module pkg/ holds: npm run build copies one to the other`,
  );
  assert.ok(published.length > 0, "an empty file is not a release module");
  assert.ok(
    published.length <= BUDGET.budgetBytes,
    `${BUDGET.artifact} is ${published.length} bytes, over its ${BUDGET.budgetBytes}-byte budget ` +
      `(recorded baseline ${BUDGET.baselineBytes}); shrink it or raise the budget deliberately`,
  );
  assert.ok(
    BUDGET.baselineBytes <= BUDGET.budgetBytes,
    "the budget is a ceiling above the measured baseline, not below it",
  );
});

test("the package publishes no runtime dependencies, and every path it names exists", () => {
  assert.equal(MANIFEST.dependencies, undefined, "zero runtime dependencies");
  assert.deepEqual(Object.keys(MANIFEST.devDependencies).sort(), ["@types/node", "typescript"]);
  for (const entry of MANIFEST.files) {
    assert.ok(existsSync(join(PACKAGE, entry)), `files lists ${entry}, which is not in the package`);
  }
});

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
import {
  existsSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

import { TorsError, VERSION } from "@azx-pbc/tors";

// Bun 1.2's node:test shim throws when called. Select the built-in runner
// without importing node:test into Bun's module graph.
const { test } = await import(process.versions.bun === undefined ? "node:test" : "bun:test");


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
    writeFileSync(join(root, "package.json"), JSON.stringify(MANIFEST));
    return await check(
      await import(pathToFileURL(join(root, "dist", "index.js")).href),
      join(root, "dist"),
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/** Runs `check` against a copy of `dist/` whose compiled module is `source`. */
async function withModule(source, check) {
  const root = mkdtempSync(join(tmpdir(), "tors-stale-"));
  try {
    cpSync(DIST, join(root, "dist"), { recursive: true });
    writeFileSync(join(root, "dist", "pkg", "tors_wasm.cjs"), source);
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
      /ssr:\s*\{\s*external:\s*\["@azx-pbc\/tors"\]/,
      "the Vite hint names its SSR setting, not esbuild/Bun's top-level option",
    );
    assert.match(
      error.message,
      /npm --prefix tors-wasm\/js run build/,
      "the source-checkout repair works from the repository root",
    );
    assert.ok(error.cause !== undefined, "the runtime's own failure is kept as the cause");
  });
});

test("the builders entry point builds specs without a compiled module", async () => {
  // The copy has no module and no `.wasm`, so a builders entry that loaded either
  // would throw here. Building every spec shape and serializing it proves the entry
  // point is pure data: a caller can assemble a rule set for another runtime.
  await withoutModule(async (pkg, dist) => {
    const builders = await import(pathToFileURL(join(dist, "builders.js")).href);
    assert.equal(builders.VERSION, pkg.VERSION, "the constants travel with the builders");

    const spec = {
      rules: [
        builders.Rule.builtin("jwt", "log:jwt_tokens"),
        builders.Rule.prefix("sk", ["sk-"], { minTail: 4 }),
        builders.Rule.segment("marker", [builders.Seg.literal("abc")]),
        builders.Rule.context("dob", ["dob"], [builders.Seg.digits(8)]),
        builders.Rule.kv("password", ["password"], {
          replace: builders.Replace.maskCapture(),
        }),
      ],
    };
    assert.deepEqual(JSON.parse(JSON.stringify(spec)), spec);
    assert.deepEqual(
      spec.rules.map((rule) => rule.kind),
      ["builtin", "prefix", "segment", "context", "kv"],
    );

    // Resolve the package's own `./builders` export in a fresh process with `pkg/`
    // absent. A direct dist import alone would not catch the export map pointing at
    // an eager-WASM entry point.
    const root = join(dist, "..");
    const entry = join(root, "check.mjs");
    writeFileSync(
      entry,
      'import { Rule, VERSION } from "@azx-pbc/tors/builders";\n' +
        'console.log(JSON.stringify({ prefixes: Rule.prefix("sk", ["sk-"], { minTail: 4 }).prefixes, version: VERSION }));\n',
    );
    const run = spawnSync(process.execPath, [entry], {
      cwd: root,
      encoding: "utf8",
      timeout: 10_000,
    });
    assert.equal(run.error, undefined, `the builders import did not finish: ${run.error?.message}`);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(JSON.parse(run.stdout), { prefixes: ["sk-"], version: VERSION });
  });
});

test("a module built from an older surface is refused when it loads", async () => {
  // The failure a partial upgrade produces: the package is the new one, the compiled
  // module beside it predates the compiled handles. Loading it must name what is
  // missing rather than failing later as `undefined is not a function`.
  await withModule('module.exports = { version: () => "0.18.1" };', (pkg) => {
    let raised;
    try {
      pkg.CompiledRedactor.fromRules([]);
    } catch (error) {
      raised = error;
    }
    assert.ok(raised instanceof pkg.TorsError, `expected the package's TorsError, got ${raised?.name}`);
    assert.equal(raised.code, "wasm_unavailable");
    assert.match(raised.message, /does not export/);
    assert.match(raised.message, /WasmRedactor/);
    assert.match(raised.message, /WasmKeyMatcher/);
    assert.match(raised.message, /older surface/, "the message says what the module is");
  });
});

test("compiled key matcher failures stay inside the package error contract", async () => {
  // Supply the unrelated exports from the real module and fail only the matcher call:
  // a native failure must not escape as the runtime's own Error class.
  const realModule = join(DIST, "pkg", "tors_wasm.cjs");
  const source = `
    const real = require(${JSON.stringify(realModule)});
    class WasmKeyMatcher {
      static from_json() {
        return {
          is_sensitive() { throw new Error("matcher native failure"); },
          matching_key() { throw new Error("matcher native failure"); },
          free() {},
        };
      }
    }
    module.exports = { ...real, WasmKeyMatcher };
  `;
  await withModule(source, (pkg) => {
    const matcher = pkg.CompiledKeyMatcher.fromKeys(["token"]);
    try {
      for (const call of [
        () => matcher.isSensitive("token"),
        () => matcher.matchingKey("token"),
      ]) {
        let raised;
        try {
          call();
        } catch (error) {
          raised = error;
        }
        assert.ok(
          raised instanceof pkg.TorsError,
          `expected the package's TorsError, got ${raised?.name}`,
        );
        assert.equal(raised.code, "wasm_error");
        assert.match(raised.message, /matcher native failure/);
      }
    } finally {
      matcher.free();
    }
  });
});

test("compiled handle disposal failures stay inside the package error contract", async () => {
  const realModule = join(DIST, "pkg", "tors_wasm.cjs");
  const source = `
    const real = require(${JSON.stringify(realModule)});
    const failedHandle = () => ({ free() { throw new Error("disposal native failure"); } });
    class WasmRedactor { static from_json() { return failedHandle(); } }
    class WasmKeyMatcher { static from_json() { return failedHandle(); } }
    module.exports = { ...real, WasmRedactor, WasmKeyMatcher };
  `;
  await withModule(source, (pkg) => {
    for (const handle of [
      pkg.CompiledRedactor.fromRules([]),
      pkg.CompiledKeyMatcher.fromKeys(["token"]),
    ]) {
      let raised;
      try {
        handle.free();
      } catch (error) {
        raised = error;
      }
      assert.ok(
        raised instanceof pkg.TorsError,
        `expected the package's TorsError, got ${raised?.name}`,
      );
      assert.equal(raised.code, "wasm_error");
      assert.match(raised.message, /disposal native failure/);
    }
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
  const output = `${linked.stdout}\n${linked.stderr}`;
  // Node reports this expected non-zero exit through `status`; Bun 1.2 also
  // sets `error`. The child output below, not that runner-specific split,
  // distinguishes the intended runtime refusal from a spawn/link failure.
  assert.notEqual(linked.status, 0, "the statically linked browser import was accepted");
  assert.match(output, /TorsError/);
  assert.match(output, /unsupported_runtime/);
  assert.doesNotMatch(output, /SyntaxError|export.*not found/i, "every public name is linked");
});

test("release lock sync rewrites both npm lockfile versions", () => {
  const workflow = readFileSync(
    join(PACKAGE, "../../.github/workflows/release-lock-sync.yml"),
    "utf8",
  );
  const command = workflow.match(
    /^\s*(\(cd tors-wasm\/js && npm install --package-lock-only --ignore-scripts\))$/m,
  )?.[1];
  assert.ok(command, "the release workflow's npm lock refresh is missing or changed directory");

  const root = mkdtempSync(join(tmpdir(), "tors-release-lock-"));
  try {
    const packageRoot = join(root, "tors-wasm/js");
    mkdirSync(packageRoot, { recursive: true });
    const released = "999.0.0";
    const manifest = { ...MANIFEST, version: released };
    delete manifest.devDependencies;
    writeFileSync(join(packageRoot, "package.json"), JSON.stringify(manifest, null, 2));
    writeFileSync(
      join(packageRoot, "package-lock.json"),
      JSON.stringify({
        name: MANIFEST.name,
        version: MANIFEST.version,
        lockfileVersion: 3,
        requires: true,
        packages: {
          "": { name: MANIFEST.name, version: MANIFEST.version, license: MANIFEST.license },
        },
      }),
    );

    const run = spawnSync("bash", ["-e", "-o", "pipefail", "-c", command], {
      cwd: root,
      env: { ...process.env, npm_config_offline: "true" },
      encoding: "utf8",
      timeout: 30_000,
    });

    assert.equal(run.error, undefined, `npm lock sync did not finish: ${run.error?.message}`);
    assert.equal(run.status, 0, run.stderr);
    const lock = JSON.parse(readFileSync(join(packageRoot, "package-lock.json"), "utf8"));
    assert.equal(lock.version, released);
    assert.equal(lock.packages[""].version, released);
    assert.equal(existsSync(join(packageRoot, "node_modules")), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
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

test("npm pack ships the compiled pair and only the declared package surface", () => {
  const run = spawnSync("npm", ["pack", "--dry-run", "--json"], {
    cwd: PACKAGE,
    encoding: "utf8",
    timeout: 30_000,
  });
  assert.equal(run.error, undefined, `npm pack did not finish: ${run.error?.message}`);
  assert.equal(run.status, 0, run.stderr);
  const [packed] = JSON.parse(run.stdout);
  const paths = packed.files.map((file) => file.path).sort();
  const generated = readdirSync(join(PACKAGE, "src"))
    .filter((name) => name.endsWith(".ts"))
    .flatMap((name) => [`dist/${name.slice(0, -3)}.js`, `dist/${name.slice(0, -3)}.d.ts`]);
  const expected = [
    ...generated,
    "dist/pkg/tors_wasm.cjs",
    "dist/pkg/tors_wasm_bg.wasm",
    "README.md",
    "LICENSE",
    "package.json",
  ].sort();
  assert.deepEqual(
    paths,
    expected,
    "the tarball must contain exactly current sources' output, the compiled pair, and package metadata",
  );
});

test("the package publishes no runtime dependencies, and every path it names exists", () => {
  assert.equal(MANIFEST.dependencies, undefined, "zero runtime dependencies");
  assert.deepEqual(Object.keys(MANIFEST.devDependencies).sort(), ["@types/node", "typescript"]);
  for (const entry of MANIFEST.files) {
    assert.ok(existsSync(join(PACKAGE, entry)), `files lists ${entry}, which is not in the package`);
  }
});

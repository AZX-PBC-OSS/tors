/**
 * What the published package promises beyond the functions themselves: it imports
 * without loading WebAssembly, it refuses a runtime it cannot run on, its version is
 * the module's, and the module it ships is the build output.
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
import { execFile, spawnSync } from "node:child_process";
import {
  cpSync,
  existsSync,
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
import { promisify } from "node:util";

import { AUTH_HEADER_SCHEMES, LOG_RULES_ALL, TorsError, VERSION } from "@azx-pbc/tors";

import { refused, test } from "./support.mjs";

const execFileAsync = promisify(execFile);

/** The package root this suite belongs to. */
const PACKAGE = join(import.meta.dirname, "..");

/** The built tree the manifest publishes. */
const DIST = join(PACKAGE, "dist");

/** The manifest read from the package. */
const MANIFEST = JSON.parse(readFileSync(join(PACKAGE, "package.json"), "utf8"));

/** Runs `check` against a copy of `dist/` with its compiled module directory omitted. */
async function withoutModule(check) {
  const root = mkdtempSync(join(tmpdir(), "tors-unbuilt-"));
  const pkgDir = join(DIST, "pkg");
  try {
    cpSync(DIST, join(root, "dist"), {
      recursive: true,
      filter: (src) => src !== pkgDir,
    });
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
    return await check(
      await import(pathToFileURL(join(root, "dist", "index.js")).href),
      join(root, "dist"),
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/** Spawns the current runtime asynchronously, returning exit status and output without throwing. */
async function runRuntime(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, args, {
      cwd: PACKAGE,
      encoding: "utf8",
      timeout: 10_000,
    });
    return { status: 0, stdout, stderr };
  } catch (error) {
    return {
      status: typeof error.code === "number" ? error.code : 1,
      stdout: error.stdout ?? "",
      stderr: error.stderr ?? "",
    };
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
    const error = refused("wasm_unavailable", () => pkg.scrubLogText("text"), pkg.TorsError);
    assert.match(error.message, /tors_wasm\.cjs/, "the message names the artefact that is missing");
    assert.match(error.message, /external/, "a resolution failure carries the bundler hint");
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
        builders.Rule.builtin("family", "log:all", { label: "family label" }),
        builders.Rule.literals("tenant", ["acme-console", "console-token"], {
          caseInsensitive: true,
        }),
        builders.Rule.prefix("sk", ["sk-"], { minTail: 4 }),
        builders.Rule.segment("marker", [builders.Seg.literal("abc")]),
        builders.Rule.context("dob", ["dob"], [builders.Seg.digits(8)]),
        builders.Rule.kv("password", ["password"], {
          replace: builders.Replace.maskCapture(),
        }),
        builders.Rule.url("outbound"),
      ],
    };
    assert.deepEqual(JSON.parse(JSON.stringify(spec)), spec);
    assert.deepEqual(
      spec.rules.map((rule) => rule.kind),
      ["builtin", "builtin", "literals", "prefix", "segment", "context", "kv", "url"],
    );

    // Resolve the package's own `./builders` export in a fresh process with `pkg/`
    // absent. A direct dist import alone would not catch the export map pointing at
    // an eager-WASM entry point.
    const root = join(dist, "..");
    const entry = join(root, "check.mjs");
    writeFileSync(
      entry,
      'import { Rule, VERSION } from "@azx-pbc/tors/builders";\n' +
        'const literals = Rule.literals("tenant", ["acme-console"], { caseInsensitive: true });\n' +
        'const preset = Rule.builtin("family", "log:all");\n' +
        'console.log(JSON.stringify({ literals, preset, version: VERSION }));\n',
    );
    const run = spawnSync(process.execPath, [entry], {
      cwd: root,
      encoding: "utf8",
      timeout: 10_000,
    });
    assert.equal(run.error, undefined, `the builders import did not finish: ${run.error?.message}`);
    assert.equal(run.status, 0, run.stderr);
    const built = JSON.parse(run.stdout);
    assert.deepEqual(built.literals.literals, ["acme-console"]);
    assert.equal(built.literals.case_insensitive, true);
    assert.equal(built.preset.builtin, "log:all");
    assert.equal(built.version, VERSION);
  });
});

test("a module built from an older surface is refused when it loads", async () => {
  // The failure a partial upgrade produces: the package is the new one, the compiled
  // module beside it predates the compiled handles. Loading it must name what is
  // missing rather than failing later as `undefined is not a function`.
  await withModule('module.exports = { version: () => "0.18.1" };', (pkg) => {
    const raised = refused(
      "wasm_unavailable",
      () => pkg.CompiledRedactor.fromRules([]),
      pkg.TorsError,
    );
    assert.match(raised.message, /WasmRedactor/);
    assert.match(raised.message, /WasmKeyMatcher/);
  });
});

test("compiled handle failures stay inside the package error contract", async () => {
  // Supply the unrelated exports from the real module and fail only the handle calls:
  // a native failure or a shape-drifting reply must not escape the package's error contract.
  const realModule = join(DIST, "pkg", "tors_wasm.cjs");
  const source = `
    const real = require(${JSON.stringify(realModule)});
    class WasmRedactor {
      static from_json() {
        return {
          max_input_chars() { return undefined; },
          overflow_replacement() { return undefined; },
          matched_labels_json() { return '{"not":"a label list"}'; },
          matched_labels_folded() { return '["credential", 7]'; },
          free() { throw new Error("disposal native failure"); },
        };
      }
    }
    class WasmKeyMatcher {
      static from_json() {
        return {
          is_sensitive() { throw new Error("matcher native failure"); },
          matching_key() { throw new Error("matcher native failure"); },
          max_input_chars() { return undefined; },
          on_limit_exceeded() { return "throw"; },
          free() { throw new Error("disposal native failure"); },
        };
      }
    }
    module.exports = { ...real, WasmRedactor, WasmKeyMatcher };
  `;
  await withModule(source, (pkg) => {
    const matcher = pkg.CompiledKeyMatcher.fromKeys(["token"]);
    for (const call of [() => matcher.isSensitive("token"), () => matcher.matchingKey("token")]) {
      const raised = refused("wasm_error", call, pkg.TorsError);
      assert.match(raised.message, /matcher native failure/);
    }
    const redactor = pkg.CompiledRedactor.fromRules([]);
    for (const [call, operation, detail] of [
      [() => redactor.matchedLabels("x"), /matchedLabels/, /not a label list/],
      [() => redactor.matchedLabelsFolded("x"), /matchedLabelsFolded/, /not a string/],
    ]) {
      const raised = refused("wasm_error", call, pkg.TorsError);
      assert.match(raised.message, operation);
      assert.match(raised.message, detail);
    }
    for (const handle of [redactor, matcher]) {
      const raised = refused("wasm_error", () => handle.free(), pkg.TorsError);
      assert.match(raised.message, /disposal native failure/);
    }
  });
});

test("constructor metadata failures free the handle instead of leaking it", async () => {
  // A handle whose metadata cannot be read is still owned by the failed
  // construction: releasing it on the way out is what keeps a rejected
  // `fromRules`/`fromJson` from leaking WASM memory for the process lifetime.
  const root = mkdtempSync(join(tmpdir(), "tors-construct-"));
  try {
    const realModule = join(DIST, "pkg", "tors_wasm.cjs");
    for (const failingMethod of ["max_input_chars", "overflow_replacement"]) {
      const freed = join(root, failingMethod);
      const maxInputRead =
        failingMethod === "max_input_chars"
          ? 'throw new Error("metadata read failure");'
          : "return undefined;";
      const overflowRead =
        failingMethod === "overflow_replacement"
          ? 'throw new Error("metadata read failure");'
          : "return undefined;";
      const source = `
        const { appendFileSync } = require("node:fs");
        const real = require(${JSON.stringify(realModule)});
        class WasmRedactor {
          static from_json() {
            return {
              max_input_chars() { ${maxInputRead} },
              overflow_replacement() { ${overflowRead} },
              free() { appendFileSync(${JSON.stringify(freed)}, "freed\\n"); },
            };
          }
        }
        module.exports = { ...real, WasmRedactor };
      `;
      await withModule(source, (pkg) => {
        const raised = refused(
          "wasm_error",
          () => pkg.CompiledRedactor.fromRules([]),
          pkg.TorsError,
        );
        assert.match(raised.message, /metadata read failure/);
        assert.equal(readFileSync(freed, "utf8"), "freed\n", `${failingMethod} freed once`);
      });
    }

    // The key matcher constructor reads the same two kinds of metadata.
    for (const failingMethod of ["max_input_chars", "on_limit_exceeded"]) {
      const freed = join(root, `key-${failingMethod}`);
      const maxInputRead =
        failingMethod === "max_input_chars"
          ? 'throw new Error("metadata read failure");'
          : "return undefined;";
      const policyRead =
        failingMethod === "on_limit_exceeded"
          ? 'throw new Error("metadata read failure");'
          : 'return "throw";';
      const source = `
        const { appendFileSync } = require("node:fs");
        const real = require(${JSON.stringify(realModule)});
        class WasmKeyMatcher {
          static from_json() {
            return {
              max_input_chars() { ${maxInputRead} },
              on_limit_exceeded() { ${policyRead} },
              free() { appendFileSync(${JSON.stringify(freed)}, "freed\\n"); },
            };
          }
        }
        module.exports = { ...real, WasmKeyMatcher };
      `;
      await withModule(source, (pkg) => {
        const raised = refused(
          "wasm_error",
          () => pkg.CompiledKeyMatcher.fromKeys(["token"]),
          pkg.TorsError,
        );
        assert.match(raised.message, /metadata read failure/);
        assert.equal(readFileSync(freed, "utf8"), "freed\n", `${failingMethod} freed once`);
      });
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("the folded result handle is freed on every success and take failure", async () => {
  const root = mkdtempSync(join(tmpdir(), "tors-fold-handle-"));
  try {
    const freed = join(root, "freed");
    const realModule = join(DIST, "pkg", "tors_wasm.cjs");
    const source = `
      const { appendFileSync } = require("node:fs");
      const real = require(${JSON.stringify(realModule)});
      class WasmFoldedText {
        constructor(source) { this.source = source; }
        take_text() { return "ab"; }
        utf16_length() { return 2; }
        take_origins() {
          if (this.source === "fail") {
            throw new Error("origin read failure");
          }
          return new Uint32Array([0, 2]);
        }
        take_origin_ends() { return undefined; }
        free() { appendFileSync(${JSON.stringify(freed)}, "freed\\n"); }
      }
      module.exports = {
        ...real,
        fold_with_offsets(source) { return new WasmFoldedText(source); },
      };
    `;
    await withModule(source, (pkg) => {
      for (let call = 0; call < 3; call += 1) {
        assert.deepEqual(pkg.foldWithOffsets("a\u200Bb", "minimal").origins, [0, 2]);
      }
      for (let call = 0; call < 2; call += 1) {
        const raised = refused(
          "wasm_error",
          () => pkg.foldWithOffsets("fail", "minimal"),
          pkg.TorsError,
        );
        assert.match(raised.message, /origin read failure/);
      }
      assert.equal(
        readFileSync(freed, "utf8"),
        "freed\n".repeat(5),
        "each success and each take failure freed its handle exactly once",
      );
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("trusted unfold reads only the requested origin endpoints", async () => {
  // A full-map scan need not materialize the public origin array, so checking
  // property descriptors alone would miss it. Count boundary reads instead of
  // relying on wall-clock timing.
  const realModule = join(DIST, "pkg", "tors_wasm.cjs");
  const source = `
    const real = require(${JSON.stringify(realModule)});
    const values = new Uint32Array(128 * 1024);
    for (let index = 0; index < values.length; index += 1) values[index] = index;
    let originReads = 0;
    const origins = new Proxy(values, {
      get(target, property, receiver) {
        if (property === Symbol.iterator) {
          throw new Error("trusted unfold iterated the full origin map");
        }
        if (typeof property === "string" && /^(0|[1-9][0-9]*)$/.test(property)) {
          originReads += 1;
        }
        return Reflect.get(target, property, target);
      },
    });
    class WasmFoldedText {
      take_text() { return "a".repeat(values.length); }
      utf16_length() { return values.length; }
      take_origins() { return origins; }
      take_origin_ends() { return undefined; }
      free() {}
    }
    module.exports = {
      ...real,
      fold_with_offsets() { return new WasmFoldedText(); },
      foldOriginReads() { return originReads; },
    };
  `;
  await withModule(source, (pkg, dist) => {
    const folded = pkg.foldWithOffsets("ignored", "minimal");
    const spans = [
      [0, 1],
      [1, 2],
      [4096, 4097],
      [folded.utf16Length - 1, folded.utf16Length],
    ];
    for (let call = 0; call < 10; call += 1) {
      assert.deepEqual(pkg.unfoldSpans(folded, spans), spans);
    }
    const raw = createRequire(import.meta.url)(join(dist, "pkg", "tors_wasm.cjs"));
    assert.equal(raw.foldOriginReads(), spans.length * 2 * 10);
  });
});

test("a key matcher from an older module surface is refused when it compiles", async () => {
  // A module built before the key matcher learned its input cap has no metadata
  // to read; the constructor must refuse with the package's own error contract
  // and release the handle rather than run uncapped.
  const realModule = join(DIST, "pkg", "tors_wasm.cjs");
  const source = `
    const real = require(${JSON.stringify(realModule)});
    class WasmKeyMatcher {
      static from_json() {
        return {
          is_sensitive() { return false; },
          matching_key() { return undefined; },
          free() {},
        };
      }
    }
    module.exports = { ...real, WasmKeyMatcher };
  `;
  await withModule(source, (pkg) => {
    const raised = refused(
      "wasm_error",
      () => pkg.CompiledKeyMatcher.fromKeys(["token"]),
      pkg.TorsError,
    );
    assert.match(raised.message, /max_input_chars/);
  });
});

test("malformed key matcher metadata is refused and frees the handle", async () => {
  const root = mkdtempSync(join(tmpdir(), "tors-key-metadata-"));
  try {
    const realModule = join(DIST, "pkg", "tors_wasm.cjs");
    for (const { name, maxInputRead, policyRead, field } of [
      {
        name: "cap",
        maxInputRead: "return null;",
        policyRead: 'return "throw";',
        field: /max_input_chars/,
      },
      {
        name: "cap-range",
        maxInputRead: "return 2 ** 32;",
        policyRead: 'return "throw";',
        field: /max_input_chars/,
      },
      {
        name: "policy",
        maxInputRead: "return undefined;",
        policyRead: 'return "redact";',
        field: /on_limit_exceeded/,
      },
    ]) {
      const freed = join(root, name);
      const source = `
        const { appendFileSync } = require("node:fs");
        const real = require(${JSON.stringify(realModule)});
        class WasmKeyMatcher {
          static from_json() {
            return {
              max_input_chars() { ${maxInputRead} },
              on_limit_exceeded() { ${policyRead} },
              free() { appendFileSync(${JSON.stringify(freed)}, "freed\\n"); },
            };
          }
        }
        module.exports = { ...real, WasmKeyMatcher };
      `;
      await withModule(source, (pkg) => {
        const raised = refused(
          "wasm_error",
          () => pkg.CompiledKeyMatcher.fromKeys(["token"]),
          pkg.TorsError,
        );
        assert.match(raised.message, field);
        assert.equal(readFileSync(freed, "utf8"), "freed\n", `${name} freed once`);
      });
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("oversized key matcher queries are answered before the compiled handle sees them", async () => {
  const realModule = join(DIST, "pkg", "tors_wasm.cjs");
  const source = `
    const real = require(${JSON.stringify(realModule)});
    class WasmKeyMatcher {
      static from_json(specJson) {
        const policy = JSON.parse(specJson).on_limit_exceeded ?? "throw";
        return {
          max_input_chars() { return 0; },
          on_limit_exceeded() { return policy; },
          is_sensitive(key) {
            if (key === "") return false;
            throw new Error("oversized key reached is_sensitive");
          },
          matching_key() { throw new Error("oversized key reached matching_key"); },
          free() {},
        };
      }
    }
    module.exports = { ...real, WasmKeyMatcher };
  `;
  await withModule(source, (pkg) => {
    for (const onLimitExceeded of ["throw", "match"]) {
      const matcher = pkg.CompiledKeyMatcher.fromKeys(["token"], {
        maxInputChars: 0,
        onLimitExceeded,
      });
      try {
        if (onLimitExceeded === "match") {
          assert.equal(matcher.isSensitive("x"), true);
        } else {
          refused("input_limit_exceeded", () => matcher.isSensitive("x"), pkg.TorsError);
        }
        refused("input_limit_exceeded", () => matcher.matchingKey("x"), pkg.TorsError);
        // An empty key fits a zero cap, so it reaches the handle and answers there.
        assert.equal(matcher.isSensitive(""), false);
      } finally {
        matcher.free();
      }
    }
  });
});

test("oversized input is answered before the compiled handle sees it", async () => {
  const realModule = join(DIST, "pkg", "tors_wasm.cjs");
  const source = `
    const real = require(${JSON.stringify(realModule)});
    class WasmRedactor {
      static from_json() {
        const handle = {
          max_input_chars() { return 0; },
          overflow_replacement() { return "***"; },
          free() {},
        };
        for (const method of [
          "scrub", "scrub_report_json", "find_spans_json", "contains",
          "matched_labels_json", "matched_labels_folded",
          "scrub_folded", "contains_folded", "find_spans_folded",
        ]) {
          handle[method] = () => { throw new Error("oversized text reached " + method); };
        }
        return handle;
      }
    }
    module.exports = { ...real, WasmRedactor };
  `;
  await withModule(source, (pkg) => {
    const redactor = pkg.CompiledRedactor.fromRules([], {
      maxInputChars: 0,
      onLimitExceeded: "redact",
    });
    try {
      assert.equal(redactor.scrub("x"), "***");
      assert.equal(redactor.scrubFolded("x"), "***");
      assert.equal(redactor.contains("x"), true);
      assert.equal(redactor.containsFolded("x"), true);
      refused("input_limit_exceeded", () => redactor.scrubReport("x"), pkg.TorsError);
      refused("input_limit_exceeded", () => redactor.findSpans("x"), pkg.TorsError);
      refused("input_limit_exceeded", () => redactor.findSpansFolded("x"), pkg.TorsError);
      refused("input_limit_exceeded", () => redactor.matchedLabels("x"), pkg.TorsError);
      refused(
        "input_limit_exceeded",
        () => redactor.matchedLabelsFolded("x"),
        pkg.TorsError,
      );
    } finally {
      redactor.free();
    }
  });
});

test("the browser, edge and worker conditions resolve the unsupported-runtime stub", async () => {
  // Resolve through the manifest's own `exports`: each condition must win over
  // Node's always-active `node` condition and produce the structured refusal.
  // Run the three condition checks concurrently (dynamic import for edge-light and
  // worker, plus a full static-link import for browser covering every public export).
  const dynamicImportScript =
    'import("@azx-pbc/tors").then(() => console.log(JSON.stringify({ imported: true })), (error) => ' +
    'console.log(JSON.stringify({ name: error.name, code: error.code, message: error.message })));';
  const names = Object.keys(await import("@azx-pbc/tors")).sort();

  const [edgeRun, workerRun, browserLinked] = await Promise.all([
    runRuntime(["--conditions=edge-light", "--input-type=module", "-e", dynamicImportScript]),
    runRuntime(["--conditions=worker", "--input-type=module", "-e", dynamicImportScript]),
    runRuntime([
      "--conditions=browser",
      "--input-type=module",
      "-e",
      `import { ${names.join(", ")} } from "@azx-pbc/tors"; console.log(${names.join(", ")});`,
    ]),
  ]);

  for (const [condition, run] of [
    ["edge-light", edgeRun],
    ["worker", workerRun],
  ]) {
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

  // A dynamic import cannot detect a missing named binding: evaluation throws before
  // the caller reads the namespace. The static browser import links every public name.
  const output = `${browserLinked.stdout}\n${browserLinked.stderr}`;
  assert.notEqual(browserLinked.status, 0, "the statically linked browser import was accepted");
  assert.match(output, /TorsError/);
  assert.match(output, /unsupported_runtime/);
  assert.doesNotMatch(output, /SyntaxError|export.*not found/i, "every public name is linked");

  // Imported in-process too, because the class a caller's `instanceof` names is the
  // one this module raises, not a look-alike error.
  const raised = await import(pathToFileURL(join(DIST, "browser.js")).href).then(
    () => assert.fail("the browser stub imported without refusing its runtime"),
    (error) => error,
  );
  assert.ok(raised instanceof TorsError, "the stub raises the package's own TorsError");
  assert.equal(raised.code, "unsupported_runtime");
});

test("the package, public version(), manifest, and compiled module agree on one semver", async () => {
  const pkg = await import("@azx-pbc/tors");
  const rawModule = createRequire(import.meta.url)("../dist/pkg/tors_wasm.cjs");

  assert.match(VERSION, /^\d+\.\d+\.\d+$/, "release-please bumps a semver line");
  assert.equal(VERSION, MANIFEST.version, "the constant matches the manifest");
  assert.equal(pkg.version(), VERSION, "version() answers the package version");
  assert.equal(rawModule.version(), MANIFEST.version, "the module matches the manifest");
});

test("the compiled module drops the retired no-limit scrubbers and keeps the parity hooks", () => {
  const rawModule = createRequire(import.meta.url)("../dist/pkg/tors_wasm.cjs");

  // The package calls only the `*_with_limit` scrubbers, so the no-limit
  // wrappers stay out of the runtime load contract. (The exports the package
  // does require are checked by name when the module loads, and the
  // behavioural suites drive them against this same compiled module.)
  for (const name of [
    "scrub_log_text",
    "scrub_secrets",
    "scrub_secrets_report_json",
    "scrub_pii",
    "scrub_pii_report_json",
  ]) {
    assert.equal(rawModule[name], undefined, `${name} must not be exported`);
  }

  // The internal parity hooks still answer with the tables the package
  // publishes, so the TypeScript mirrors cannot drift from Rust.
  assert.deepEqual(JSON.parse(rawModule.auth_header_schemes_json()), AUTH_HEADER_SCHEMES);
  assert.deepEqual(JSON.parse(rawModule.log_rules_all_json()), LOG_RULES_ALL);
});

test("the published module is the build output", () => {
  const artifact = join("dist", "pkg", "tors_wasm_bg.wasm");
  const published = readFileSync(join(PACKAGE, artifact));
  const built = readFileSync(join(PACKAGE, "pkg", "tors_wasm_bg.wasm"));

  assert.ok(
    published.equals(built),
    `${artifact} is not the module pkg/ holds: npm run build copies one to the other`,
  );
  assert.ok(published.length > 0, "an empty file is not a release module");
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

/**
 * The documentation's worked examples, pinned: every output literal `docs/wasm.md`
 * and this package's `README.md` show for the features their sections document is
 * re-derived here against the built package — the same discipline
 * `tests/test_docs_examples.py` applies to the Python docs' examples. A behavior
 * change that would turn a documented example into a lie fails here first, before
 * the docs drift. Each entry names the exact literal the doc comment shows, so a doc
 * edit that desyncs from a pinned output is caught too.
 *
 * Run it against the built package:
 *
 * ```sh
 * wasm-pack build tors-wasm --target nodejs --out-dir js/pkg --release
 * npm --prefix tors-wasm/js run build && npm --prefix tors-wasm/js test
 * ```
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  CompiledKeyMatcher,
  CompiledRedactor,
  foldWithOffsets,
  scrubLogText,
  scrubPii,
  scrubSecrets,
  scrubSecretsReport,
  stripInvisible,
  unfoldSpans,
} from "@azx-pbc/tors";
import { Replace, Rule, Seg } from "@azx-pbc/tors/builders";

import { refused } from "./support.mjs";

// Bun 1.2's node:test shim throws when called. Select the built-in runner
// without importing node:test into Bun's module graph.
const { test } = await import(process.versions.bun === undefined ? "node:test" : "bun:test");
/** The package root, the documents whose examples are pinned here, and the front page. */
const PACKAGE = join(dirname(fileURLToPath(import.meta.url)), "..");
const WASM_DOC = readFileSync(join(PACKAGE, "../../docs/wasm.md"), "utf8");
const README = readFileSync(join(PACKAGE, "README.md"), "utf8");
/** The repository's front page, which states the same runtime floors. */
const ROOT_README = readFileSync(join(PACKAGE, "../../README.md"), "utf8");
/** The floors the manifest declares, the one source the three documents restate. */
const ENGINES = JSON.parse(readFileSync(join(PACKAGE, "package.json"), "utf8")).engines;

/**
 * One pinned example: the call as the doc shows it, the deep-equality answer the
 * built package gives, and the exact document excerpt tying that call to its result.
 */
function example(doc, call, expected, shown) {
  const actual = call();
  assert.deepEqual(actual, expected, `${shown} — in ${doc === WASM_DOC ? "docs/wasm.md" : "README.md"}`);
  assert.ok(doc.includes(shown), `docs no longer show the pinned example: ${shown}`);
}

test("docs/wasm.md built-in scrubbers", () => {
  const doc = WASM_DOC;
  example(doc, () => scrubLogText("GET /login?password=hunter2"), "GET /login?password=***", 'scrubLogText("GET /login?password=hunter2"); // "GET /login?password=***"');
  example(doc, () => scrubSecrets("AKIAIOSFODNN7EXAMPLE"), "AKIA~d46f248e6407", 'scrubSecrets("AKIAIOSFODNN7EXAMPLE");        // "AKIA~d46f248e6407"');
  example(doc, () => scrubPii("george@example.com"), "@example.com~3efaacf93a33", 'scrubPii("george@example.com");              // "@example.com~3efaacf93a33"');

  const report = scrubSecretsReport("🔐 AKIAIOSFODNN7EXAMPLE");
  example(doc, () => report.text, "🔐 AKIA~d46f248e6407", 'report.text;     // "🔐 AKIA~d46f248e6407"');
  example(doc, () => report.redacted, { aws_access_key: 1 }, "report.redacted; // { aws_access_key: 1 }");
  example(
    doc,
    () => report.spans[0],
    { type: "aws_access_key", start: 3, end: 23 },
    'report.spans[0]; // { type: "aws_access_key", start: 3, end: 23 }',
  );
});

test("docs/wasm.md fold, then detect", () => {
  const doc = WASM_DOC;
  const source = "🔐\u200Bkey AKIAIOSFODNN7EXAMPLE";
  const folded = foldWithOffsets(source, "renderless");
  const report = scrubSecretsReport(folded.text);
  const [span] = unfoldSpans(folded, report.spans);
  example(doc, () => source.slice(span.start, span.end), "AKIAIOSFODNN7EXAMPLE", 'source.slice(span.start, span.end); // "AKIAIOSFODNN7EXAMPLE"');
});

test("docs/wasm.md names stripInvisible's own mode set", () => {
  // `stripInvisible` deletes under the fold tables but takes three modes of its
  // own, so the sentence that follows the four fold modes with "the same tables"
  // is the one a caller misreads into an `invalid_mode` refusal.
  assert.equal(
    stripInvisible("a é\u200bb"),
    "a éb",
    "the default strip mode keeps printable non-ASCII",
  );
  refused("invalid_mode", () => stripInvisible("a é\u200bb", "ascii_printable"));
  // Prose, so compared over collapsed whitespace: a reflow of the page must not
  // break the pin, but deleting the clause must.
  assert.ok(
    WASM_DOC.replace(/\s+/g, " ").includes(
      '`stripInvisible` deletes under the same tables: it takes `"renderless"` (its default), `"default_ignorable"`, or `"minimal"` — not `"ascii_printable"`, which is a fold mode alone.',
    ),
    "docs no longer name stripInvisible's own mode set",
  );
});

test("docs/wasm.md UTF-16 offset semantics", () => {
  const doc = WASM_DOC;
  const text = "🔐 AKIAIOSFODNN7EXAMPLE";
  const report = scrubSecretsReport(text);
  example(
    doc,
    () => text.slice(report.spans[0].start, report.spans[0].end),
    "AKIAIOSFODNN7EXAMPLE",
    '"🔐 AKIAIOSFODNN7EXAMPLE".slice(report.spans[0].start, report.spans[0].end);\n// "AKIAIOSFODNN7EXAMPLE" — starts at 3, the code unit after the space',
  );
  assert.equal(report.spans[0].start, 3);

  example(doc, () => refused("argument_not_utf8", () => scrubLogText("\ud800")).code, "argument_not_utf8", 'error.code === "argument_not_utf8"');
});

test("docs/wasm.md compiled redactor", () => {
  const doc = WASM_DOC;
  // `free()` in a `finally`, not `using`: this suite must parse on the oldest
  // Node the manifest declares, and `using` is a later language feature.
  const redactor = CompiledRedactor.fromRules([
    Rule.prefix("hold_token", ["sk-"], {
      minTail: 7,
      tailCharset: "token_dot",
      replace: Replace.maskCapture(),
    }),
    Rule.context(
      "dob",
      ["dob"],
      [Seg.digits(2), Seg.literal("/"), Seg.digits(2), Seg.literal("/"), Seg.digits(4)],
      { validator: "calendar_date" },
    ),
  ]);
  try {
    example(doc, () => redactor.scrub("account=sk-abc12345"), "account=sk-***", 'redactor.scrub("account=sk-abc12345"); // "account=sk-***"');
    example(doc, () => redactor.scrub("dob 02/29/2024"), "dob ***", 'redactor.scrub("dob 02/29/2024");      // "dob ***"');
    assert.equal(redactor.scrub("dob 02/29/2023"), "dob 02/29/2023", "the calendar validator rejects a non-date");

    const report = redactor.scrubReport("account=sk-abc12345 and sk-sh9H3sK2w1");
    example(doc, () => report.text, "account=sk-*** and sk-***", 'report.text;   // "account=sk-*** and sk-***"');
    example(doc, () => report.counts, { hold_token: 2 }, "report.counts; // { hold_token: 2 }");

    example(
      doc,
      () => redactor.findSpans("account=sk-abc12345"),
      [{ rule: "hold_token", label: "hold_token", start: 8, end: 19 }],
      'redactor.findSpans("account=sk-abc12345"); // [{ rule: "hold_token", label: "hold_token", start: 8, end: 19 }]',
    );
    example(doc, () => redactor.contains("account=sk-abc12345"), true, 'redactor.contains("account=sk-abc12345");  // true');
  } finally {
    redactor.free();
  }
});

test("docs/wasm.md sensitive keys", () => {
  const doc = WASM_DOC;
  const matcher = CompiledKeyMatcher.fromKeys(["token"], { matchMode: "segment" });
  try {
    example(doc, () => matcher.isSensitive("http.request.header.token"), true, 'matcher.isSensitive("http.request.header.token"); // true');
    example(doc, () => matcher.isSensitive("tokenizer.version"), false, 'matcher.isSensitive("tokenizer.version");         // false');
    example(doc, () => matcher.matchingKey("http.request.header.token"), "token", 'matcher.matchingKey("http.request.header.token"); // "token" — the entry it matched');
  } finally {
    matcher.free();
  }
});

test("docs/wasm.md disposal", () => {
  const doc = WASM_DOC;
  const redactor = CompiledRedactor.fromRules([
    Rule.prefix("hold_token", ["sk-"], { minTail: 7 }),
  ]);
  redactor.free();
  assert.doesNotThrow(() => redactor.free(), "a double free() must be a no-op");
  example(doc, () => refused("handle_disposed", () => redactor.scrub("sk-abc12345")).code, "handle_disposed", '// TorsError: code "handle_disposed" — compile a new redactor instead');
});

test("docs/wasm.md error taxonomy", () => {
  const doc = WASM_DOC;
  example(doc, () => refused("invalid_argument", () => foldWithOffsets("abc", undefined, -1)).code, "invalid_argument", "| `invalid_argument` | a numeric limit is negative, fractional, non-finite, or above `u32::MAX`; unfold coordinates are empty or out of bounds |");
  example(doc, () => refused("char_limit_exceeded", () => foldWithOffsets("abc", undefined, 2)).code, "char_limit_exceeded", "| `char_limit_exceeded` | folding exceeded a valid `maxChars` limit |");
  // The two rows a reader most easily confuses, each refused by the input that
  // actually produces it: an unknown FIELD is `invalid_spec`, an unknown
  // closed-vocabulary NAME is `invalid_rule`.
  example(
    doc,
    () =>
      refused("invalid_spec", () =>
        CompiledRedactor.fromRules([{ kind: "prefix", name: "x", nope: 1 }]),
      ).code,
    "invalid_spec",
    "| `invalid_spec` | a spec document parses but is not a valid spec (unknown field, missing name, …) |",
  );
  example(
    doc,
    () => refused("invalid_rule", () => CompiledRedactor.fromRules([{ kind: "prefx", name: "x" }])).code,
    "invalid_rule",
    "| `invalid_rule` | an unknown rule or other closed-vocabulary name |",
  );
  // An unknown preset word crosses bare, so the crate's JSON parse refuses it:
  // `invalid_mode` is the fold and strip modes' code alone, and a caller that
  // matched on it for a mistyped preset would never fire.
  example(
    doc,
    () => refused("invalid_json", () => scrubLogText("text", "nope")).code,
    "invalid_json",
    '| `invalid_json` | a JSON argument does not parse: a spec document, a rule-name selection, or a preset word other than `"default"`/`"all"` |',
  );
  example(
    doc,
    () => refused("invalid_mode", () => foldWithOffsets("abc", "nope")).code,
    "invalid_mode",
    "| `invalid_mode` | an unknown fold or strip mode name |",
  );
});

test("README.md scrub and fold examples", () => {
  const doc = README;
  example(
    doc,
    () => scrubLogText("GET /login?password=hunter2"),
    "GET /login?password=***",
    'scrubLogText("GET /login?password=hunter2");      // "GET /login?password=***"',
  );
  example(doc, () => scrubSecrets("AKIAIOSFODNN7EXAMPLE"), "AKIA~d46f248e6407", 'scrubSecrets("AKIAIOSFODNN7EXAMPLE");             // "AKIA~d46f248e6407"');
  example(doc, () => scrubPii("george@example.com"), "@example.com~3efaacf93a33", 'scrubPii("george@example.com");                   // "@example.com~3efaacf93a33"');

  const report = scrubSecretsReport("🔐 AKIAIOSFODNN7EXAMPLE");
  example(doc, () => report.text, "🔐 AKIA~d46f248e6407", 'report.text;             // "🔐 AKIA~d46f248e6407"');
  example(doc, () => report.redacted, { aws_access_key: 1 }, "report.redacted;         // { aws_access_key: 1 }");
  example(
    doc,
    () => report.spans[0],
    { type: "aws_access_key", start: 3, end: 23 },
    'report.spans[0];         // { type: "aws_access_key", start: 3, end: 23 }',
  );

  const source = "🔐\u200Bkey AKIAIOSFODNN7EXAMPLE";
  const folded = foldWithOffsets(source, "renderless");
  const secretReport = scrubSecretsReport(folded.text);
  const [span] = unfoldSpans(folded, secretReport.spans);
  example(doc, () => source.slice(span.start, span.end), "AKIAIOSFODNN7EXAMPLE", 'source.slice(span.start, span.end);                   // "AKIAIOSFODNN7EXAMPLE"');

  example(doc, () => refused("argument_not_utf8", () => scrubLogText("\ud800")).code, "argument_not_utf8", 'error.code === "argument_not_utf8"');
  example(doc, () => refused("invalid_argument", () => foldWithOffsets("abc", undefined, -1)).code, "invalid_argument", "foldWithOffsets(\"abc\", undefined, -1);   // invalid_argument");
  example(doc, () => refused("char_limit_exceeded", () => foldWithOffsets("abc", undefined, 2)).code, "char_limit_exceeded", "foldWithOffsets(\"abc\", undefined, 2);    // char_limit_exceeded");
});

test("documentation names the real report and Python-mapping boundaries", () => {
  assert.match(WASM_DOC, /`scrubSecrets` and `scrubPii` have `…Report` twins/);
  assert.doesNotMatch(WASM_DOC, /Every scrubber has a `…Report` twin/);
  assert.match(WASM_DOC, /\| `invalid_rule` \| an unknown rule or other closed-vocabulary name \|/);
  for (const doc of [WASM_DOC, README]) {
    assert.ok(
      doc.includes("JSON.parse(JSON.stringify(rule))"),
      "Python consumes the parsed mapping in its rules list, not a JSON string",
    );
  }
});

test("bundling guidance uses Vite's SSR externalization setting", () => {
  for (const doc of [WASM_DOC, README]) {
    assert.match(
      doc,
      /ssr:\s*\{\s*external:\s*\["@azx-pbc\/tors"\]/,
      "Vite does not read esbuild/Bun's top-level external option",
    );
  }
});

test("the documented runtime floors are the manifest's engines", () => {
  // Three surfaces restate the floors and one manifest carries them, so an
  // `engines` bump that leaves the documents behind is exactly the drift this
  // file exists to stop — and the wording-tolerant match means a reword of the
  // sentence survives while a changed number does not.
  for (const key of ["node", "bun"]) {
    assert.equal(typeof ENGINES?.[key], "string", `package.json engines.${key} is gone`);
  }
  const declared = (range) => range.replace(/[^0-9.]/g, "");
  for (const [name, doc] of [
    ["docs/wasm.md", WASM_DOC],
    ["tors-wasm/js/README.md", README],
    ["README.md", ROOT_README],
  ]) {
    for (const [runtime, key] of [
      ["Node", "node"],
      ["Bun", "bun"],
    ]) {
      const stated = [
        ...doc
          .replace(/\s+/g, " ")
          .matchAll(new RegExp(`${runtime}[^.]{0,8}?>=\\s*(\\d+(?:\\.\\d+)*)`, "g")),
      ].map((match) => match[1]);
      assert.deepEqual(
        [...new Set(stated)],
        [declared(ENGINES[key])],
        `${name} states ${runtime} floors ${JSON.stringify(stated)} while package.json ` +
          `engines.${key} is ${ENGINES[key]}: move the documents and the manifest together`,
      );
    }
  }
});

test("a document offering `using` names the runtimes that parse it", () => {
  // `using` is a language feature newer than the declared Node floor and fails
  // at parse time there, so a document that offers it has to name the runtime
  // that parses it and the floor that does not. The suite itself is proved on
  // the floor by the `wasm-node` lane's declared-floor rerun; this keeps the
  // sentence a Node 22 reader needs from drifting out of the pages.
  for (const [name, doc] of [
    ["docs/wasm.md", WASM_DOC],
    ["tors-wasm/js/README.md", README],
  ]) {
    const prose = doc.replace(/\s+/g, " ");
    assert.match(prose, /`using`/, `${name} no longer documents the \`using\` form`);
    assert.match(
      prose,
      /Node ?24\+/,
      `${name} offers \`using\` without naming a runtime that parses it`,
    );
    assert.match(
      prose,
      /Node ?22\b/,
      `${name} offers \`using\` without naming the floor that rejects it`,
    );
  }
});

test("README.md compiled-handle examples", () => {
  const doc = README;
  // `free()` in a `finally`, not `using`: this suite must parse on the oldest
  // Node the manifest declares, and `using` is a later language feature.
  const redactor = CompiledRedactor.fromRules([
    Rule.prefix("hold_token", ["sk-"], {
      minTail: 7,
      tailCharset: "token_dot",
      replace: Replace.maskCapture(),
    }),
    Rule.context(
      "dob",
      ["dob"],
      [Seg.digits(2), Seg.literal("/"), Seg.digits(2), Seg.literal("/"), Seg.digits(4)],
      { validator: "calendar_date" },
    ),
  ]);
  const matcher = CompiledKeyMatcher.fromKeys(["token"], { matchMode: "segment" });
  try {
    example(doc, () => redactor.scrub("account=sk-abc12345"), "account=sk-***", 'redactor.scrub("account=sk-abc12345"); // "account=sk-***"');
    example(doc, () => redactor.scrub("dob 02/29/2024"), "dob ***", 'redactor.scrub("dob 02/29/2024");      // "dob ***"');
    assert.equal(redactor.scrub("dob 02/29/2023"), "dob 02/29/2023", "the calendar validator rejects a non-date");

    example(doc, () => matcher.isSensitive("http.request.header.token"), true, 'matcher.isSensitive("http.request.header.token"); // true');
    example(doc, () => matcher.isSensitive("tokenizer.version"), false, 'matcher.isSensitive("tokenizer.version");         // false');
    example(doc, () => matcher.matchingKey("http.request.header.token"), "token", 'matcher.matchingKey("http.request.header.token"); // "token"');
  } finally {
    redactor.free();
    matcher.free();
  }

  const disposed = CompiledRedactor.fromRules([Rule.prefix("x", ["sk-"], { minTail: 7 })]);
  disposed.free();
  example(doc, () => refused("handle_disposed", () => disposed.scrub("sk-12345678")).code, "handle_disposed", "fails immediately with `handle_disposed`.");
});

/**
 * What a consumer of `@azx-pbc/tors` gets when it compiles its own rules: the portable
 * builders, the compiled redactor and key matcher, and the disposal protocol over the
 * WASM handles underneath them.
 *
 * Every case runs against the built package through the manifest's own `exports` map,
 * so it exercises the loader, the boundary guards and the error translation a consumer
 * gets. Run it after building the module and the package:
 *
 * ```sh
 * wasm-pack build tors-wasm --target nodejs --out-dir js/pkg --release
 * npm --prefix tors-wasm/js run build && npm --prefix tors-wasm/js test
 * ```
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  CompiledKeyMatcher,
  CompiledRedactor,
  LOG_RULES_ALL,
  LOG_RULES_DEFAULT,
  PII_RULES_ALL,
  PII_RULES_DEFAULT,
  PII_RULES_STRUCTURED,
  SECRET_RULES_ALL,
  SECRET_RULES_DEFAULT,
  scrubLogText,
  scrubPiiReport,
  scrubSecretsReport,
} from "@azx-pbc/tors";
import { Replace, Rule, Seg } from "@azx-pbc/tors/builders";

import { refused, test, utf16OffsetOfCodePoint, withHandle } from "./support.mjs";

/**
 * The shared cross-surface parity matrix: one canonical JSON document of
 * portable spec documents, query keys, and expected outcomes, consumed
 * unchanged by the Rust core tests, the Python tests, and the WASM Rust
 * tests. Each suite maps a document onto its own constructor and asserts
 * the same observable answer.
 */
const PARITY_MATRIX = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../../tests/key_matcher_parity.json", import.meta.url)), "utf8"),
);

/**
 * Assert one limit-parity expectation: a value, `null`, or `{ refused: code }`.
 * The same document drives every surface, so the refusal code is pinned here too;
 * `matchingKey` answers `undefined` for "no match", which the document spells `null`.
 */
function assertExpectation(matcher, method, key, expected, name) {
  if (expected !== null && typeof expected === "object") {
    refused(expected.refused, () => matcher[method](key));
    return;
  }
  const actual = matcher[method](key);
  assert.equal(
    method === "matchingKey" ? (actual ?? null) : actual,
    expected,
    `${name}: ${method}(${key})`,
  );
}

/** The package root this suite belongs to. */
const PACKAGE = join(import.meta.dirname, "..");

/** One portable spec and its pinned observations, shared with the Python and
 * tors-wasm suites so all three real entry points answer the same. */
const PORTABLE_SPEC = new URL(
  "../../../tests/fixtures/redactor-portable-spec.json",
  import.meta.url,
);

/** The whole PEM block the truncated-PEM lane consumes. */
const PEM_BLOCK = "-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----";

/** A PEM private key header with no footer: the truncation lane redacts to end of text. */
const TRUNCATED_PEM = "failed parsing -----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA12345";

/** A JWT: three base64url segments, the first starting with `eyJ`. */
const JWT = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLW1hdGVyaWFs";

/** Sensitive telemetry attribute key segments. */
const TELEMETRY_KEYS = [
  "authorization",
  "cookie",
  "password",
  "passwd",
  "secret",
  "token",
  "credential",
  "credentials",
  "session",
  "api.key",
  "api-key",
  "api_key",
  "apikey",
  "email",
];

/** What the boundary substitutes for each lone UTF-16 surrogate. */
const REPLACEMENT = "\ufffd";

/** A compiled span as `[start, end, rule]`, the values a report promises. */
function spanRange(span) {
  return [span.start, span.end, span.rule];
}

// --- the builders ---------------------------------------------------------

test("the builders emit the portable schema's snake_case document", () => {
  assert.deepEqual(Rule.prefix("sk", ["sk-"], { minTail: 4 }), {
    kind: "prefix",
    name: "sk",
    prefixes: ["sk-"],
    min_tail: 4,
    max_tail: null,
    maximal: true,
    tail_charset: "token",
    case_insensitive: false,
    left_boundary: "token",
    right_boundary: "none",
    escape_carveouts: false,
    validator: null,
    allow_prefixes: [],
    allow_exact: [],
    allow_case_insensitive: false,
    label: null,
    priority: 0,
    stage: 0,
    replace: null,
  });
  assert.deepEqual(Seg.digits(4, 8), {
    kind: "run",
    charset: "digits",
    min: 4,
    max: 8,
    maximal: false,
    capture: false,
  });
  assert.deepEqual(Seg.run("token", { min: 4, max: 8 }), {
    kind: "run",
    charset: "token",
    min: 4,
    max: 8,
    maximal: true,
    capture: false,
  });
  assert.deepEqual(Replace.maskCapture(), { mode: "mask_capture", mask: "***" });
  assert.deepEqual(Replace.token(), { mode: "token", prefix: null });
  assert.deepEqual(Rule.literals("known", ["cg-secret-one"]), {
    kind: "literals",
    name: "known",
    literals: ["cg-secret-one"],
    case_insensitive: false,
    left_boundary: "none",
    right_boundary: "none",
    validator: null,
    allow_prefixes: [],
    allow_exact: [],
    allow_case_insensitive: false,
    label: null,
    priority: 0,
    stage: 0,
    replace: null,
  });
  assert.deepEqual(Rule.builtin("jwt", "log:jwt_tokens"), {
    kind: "builtin",
    name: "jwt",
    builtin: "log:jwt_tokens",
    allow_prefixes: [],
    allow_exact: [],
    allow_case_insensitive: false,
    label: null,
    priority: 0,
    stage: 0,
    replace: null,
  });
  assert.deepEqual(Rule.url("outbound"), {
    kind: "url",
    name: "outbound",
    schemes: ["http", "https"],
    allow_hosts: [],
    allow_prefixes: [],
    allow_exact: [],
    allow_case_insensitive: false,
    label: null,
    priority: 0,
    stage: 0,
    replace: null,
  });
  assert.deepEqual(Rule.url("ftp", { schemes: ["ftp"], allowHosts: ["*.example.test"] }), {
    kind: "url",
    name: "ftp",
    schemes: ["ftp"],
    allow_hosts: ["*.example.test"],
    allow_prefixes: [],
    allow_exact: [],
    allow_case_insensitive: false,
    label: null,
    priority: 0,
    stage: 0,
    replace: null,
  });
  assert.deepEqual(
    Rule.kv("k", ["password"], { keyMatch: "segment", caseFold: "unicode", splitCamelCase: true }),
    {
      kind: "kv",
      name: "k",
      keys: ["password"],
      key_match: "segment",
      separators: "._-",
      anchors: ["query", "conninfo"],
      allow_spaces: false,
      quote_modes: ["single", "double", "unquoted"],
      case_insensitive: true,
      split_camel_case: true,
      separator_equivalence: false,
      case_fold: "unicode",
      preserve_key: true,
      validator: null,
      allow_prefixes: [],
      allow_exact: [],
      allow_case_insensitive: false,
      label: null,
      priority: 0,
      stage: 0,
      replace: null,
    },
  );
});

test("Rule.kv carries separatorEquivalence into exact-mode redaction", () => {
  const rule = Rule.kv("k", ["api_key"], { separatorEquivalence: true });
  assert.equal(rule.key_match, "exact");
  assert.equal(rule.separator_equivalence, true);

  withHandle(CompiledRedactor.fromRules([rule]), (redactor) => {
    assert.equal(
      redactor.scrub("api-key=secret1&api.key=secret2&api_key=secret3"),
      "api-key=***&api.key=***&api_key=***",
      "exact-mode separatorEquivalence covers every separator spelling of the whole key",
    );
    assert.equal(
      redactor.scrub("x-api-key=keep&x.api.key=keep&api_key_v2=keep"),
      "x-api-key=keep&x.api.key=keep&api_key_v2=keep",
      "exact mode still rejects prefixed and extended keys",
    );
  });
});

test("a bare string is refused rather than becoming single-character entries", () => {
  // `list("sk-")` would be `["s", "k", "-"]`: a rule scanning text the caller never
  // meant, so the builders refuse the spelling the engine refuses.
  for (const build of [
    () => Rule.prefix("p", "sk-"),
    () => Rule.prefix("p", 4),
    () => Rule.segment("s", "abc"),
    () => Rule.context("c", "dob", [Seg.literal("x")]),
    () => Rule.context("c", ["dob"], "digits"),
    () => Rule.kv("k", "password"),
    () => Rule.literals("l", "cg-secret-one"),
    () => Rule.literals("l", 4),
    () => Rule.prefix("p", ["sk-"], { allowPrefixes: "sk-" }),
    () => Rule.kv("k", ["password"], { anchors: "query" }),
    () => Rule.kv("k", ["password"], { quoteModes: "double" }),
    () => Rule.url("u", { schemes: "https" }),
    () => Rule.url("u", { allowHosts: "docs.example.test" }),
  ]) {
    refused("invalid_argument", build);
  }

  // The accepted spelling is copied, so a later mutation of the caller's array cannot
  // change a spec that was already built.
  const prefixes = ["sk-"];
  const rule = Rule.prefix("p", prefixes);
  prefixes.push("pk-");
  assert.deepEqual(rule.prefixes, ["sk-"]);
});

test("every rule kind compiles and redacts what it declares", () => {
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("jwt", "log:jwt_tokens", {
        label: "JWT token",
        replace: Replace.literal("<jwt>"),
      }),
      Rule.prefix("sk", ["sk-"], { minTail: 4 }),
      Rule.segment("marker", [Seg.literal("account")]),
      Rule.context(
        "dob",
        ["dob"],
        [Seg.digits(2), Seg.literal("/"), Seg.digits(2), Seg.literal("/"), Seg.digits(4)],
        { sepChars: " \t:#-./" },
      ),
      Rule.kv("password", ["password"]),
      Rule.literals("known", ["cg-secret-one"]),
      Rule.url("outbound", { schemes: ["https"], allowHosts: ["docs.example.test"] }),
    ]),
    (redactor) => {
      assert.equal(redactor.scrub(`auth=${JWT}`), "auth=<jwt>");
      assert.equal(
        redactor.scrubReport(`auth=${JWT}`).spans[0].label,
        "JWT token",
        "a built-in rule honours its own label and replacement",
      );
      assert.equal(redactor.scrub("key sk-abc12345 end"), "key *** end");
      assert.equal(redactor.scrub("my account here"), "my *** here");
      assert.equal(
        redactor.scrub("dob 02/29/2024 and dob 13/45/2024"),
        "dob *** and dob ***",
        "the trigger phrase and its separator are kept; only the value is redacted",
      );
      assert.equal(redactor.scrub("?password=hunter2&x=1"), "?password=***&x=1");
      assert.equal(redactor.scrub("cg-secret-one here"), "*** here");
      assert.equal(
        redactor.scrub('password="hunter2"'),
        'password="***"',
        "quoted kv redaction preserves the surrounding quotes",
      );
      assert.equal(
        redactor.scrub('password=""'),
        'password=""',
        "empty quoted kv values are left untouched",
      );
      assert.equal(
        redactor.scrub("see https://user:pw@example.test/x now"),
        "see *** now",
        "a URL rule redacts its whole token, userinfo included",
      );
      assert.equal(
        redactor.scrub("see https://docs.example.test/x now"),
        "see https://docs.example.test/x now",
        "an allowlisted host keeps its URL in the clear",
      );
      assert.equal(
        redactor.scrub("see ftp://example.test/x now"),
        "see ftp://example.test/x now",
        "a scheme this rule did not configure is not a URL for it",
      );
    },
  );
});

// --- the url rule ---------------------------------------------------------

test("the url builder and the literal spec are interchangeable", () => {
  const text = "get ftp://files.example.test/a and ftp://files.example.test.evil.test/b";
  withHandle(
    CompiledRedactor.fromRules([
      Rule.url("outbound", {
        schemes: ["ftp"],
        allowHosts: ["*.example.test"],
        replace: Replace.literal("<url>"),
      }),
    ]),
    (built) => {
      withHandle(
        CompiledRedactor.fromJson(
          JSON.stringify({
            rules: [
              {
                kind: "url",
                name: "outbound",
                schemes: ["ftp"],
                allow_hosts: ["*.example.test"],
                replace: { mode: "literal", value: "<url>" },
              },
            ],
          }),
        ),
        (literal) => {
          assert.equal(built.scrub(text), literal.scrub(text));
          assert.equal(
            built.scrub(text),
            "get ftp://files.example.test/a and <url>",
            "a wildcard covers subdomain labels, never a suffix spoof",
          );
          assert.deepEqual(built.scrubReport(text), literal.scrubReport(text));
          assert.deepEqual(built.findSpans(text), literal.findSpans(text));
        },
      );
    },
  );
});

test("the default url rule covers both web schemes and exempts nothing", () => {
  const ruleSets = [
    [Rule.url("outbound")],
    // The portable mapping takes the same defaults when it omits both lists.
    [{ kind: "url", name: "outbound" }],
  ];
  for (const rules of ruleSets) {
    withHandle(CompiledRedactor.fromRules(rules), (redactor) => {
      for (const text of [
        "http://example.test/x",
        "HTTPS://example.test/a?b=c#d",
        "see https://example.test/x now",
      ]) {
        assert.equal(redactor.contains(text), true, text);
      }
      assert.equal(redactor.scrub("see https://example.test/x now"), "see *** now");
      for (const text of ["mailto:ada@example.test", "ftp://example.test/x", "plain prose"]) {
        assert.equal(redactor.scrub(text), text, text);
      }
    });
  }
});

test("a url rule exempts a reviewed credentialed URL through allowExact", () => {
  withHandle(
    CompiledRedactor.fromRules([
      Rule.url("outbound", { allowExact: ["https://svc:pw@allowlisted.example/x"] }),
    ]),
    (redactor) => {
      // The one exemption a host list can never express: an exact URL naming its own
      // credentials, which is why the allowlists ride every rule kind.
      assert.equal(
        redactor.scrub("https://svc:pw@allowlisted.example/x"),
        "https://svc:pw@allowlisted.example/x",
      );
      assert.equal(redactor.scrub("https://svc:pw@other.example/x"), "***");
    },
  );
});

test("url spans are UTF-16 offsets of the caller's string", () => {
  withHandle(CompiledRedactor.fromRules([Rule.url("outbound")]), (redactor) => {
    const url = "https://example.test/a?b=c#d";
    // An astral scalar is two code units and one scalar, and a lone surrogate is one
    // code unit and one masked scalar, so each prefix exercises one half of the
    // conversion between the module's coordinates and the caller's string.
    for (const prefix of ["🔐 ", "🔐\ud800 "]) {
      const text = `${prefix}${url}`;
      const report = redactor.scrubReport(text);
      assert.equal(report.spans.length, 1, prefix);
      const [span] = report.spans;
      assert.equal(text.slice(span.start, span.end), url, prefix);
      assert.deepEqual(redactor.findSpans(text), report.spans, prefix);
      assert.deepEqual(redactor.findSpansFolded(text), report.spans, prefix);
    }
  });
});

test("a url rule refuses what it cannot carry", () => {
  // The two list fields carry documented defaults, so an explicit null must be
  // reported rather than read as one of them.
  for (const options of [{ schemes: null }, { allowHosts: null }]) {
    refused("invalid_spec", () => Rule.url("u", options));
  }
  // An empty scheme list matches nothing, and a validator or a mask_capture frame
  // has no capture on a whole URL token.
  for (const rule of [
    { kind: "url", name: "u", schemes: [] },
    { kind: "url", name: "u", schemes: [""] },
    { kind: "url", name: "u", schemes: ["ht tp"] },
    { kind: "url", name: "u", allow_hosts: ["evil test"] },
    { kind: "url", name: "u", validator: "ipv4" },
    { kind: "url", name: "u", capture: true },
    { kind: "url", name: "u", replace: { mode: "mask_capture" } },
  ]) {
    refused("invalid_spec", () => CompiledRedactor.fromJson(JSON.stringify({ rules: [rule] })));
  }
});

// --- bounded rounds -------------------------------------------------------

/** A two-link cascade that needs a second round to converge. */
function cascade(options) {
  return CompiledRedactor.fromRules(
    [
      Rule.literals("grow", ["G"], { stage: 1, replace: Replace.literal("XY") }),
      Rule.literals("expand", ["XY"], { stage: 0, replace: Replace.literal("abcdefghijkl") }),
    ],
    options,
  );
}

/**
 * Two rules that undo each other across stages: each round ends back at `"a"`,
 * but convergence is per-edit (a round with cancelling stage edits still made
 * changing edits and never counts as converged).
 */
function pingPong(options) {
  return CompiledRedactor.fromRules(
    [
      Rule.literals("forward", ["a"], { stage: 0, replace: Replace.literal("b") }),
      Rule.literals("back", ["b"], { stage: 1, replace: Replace.literal("a") }),
    ],
    { maxRounds: 2, ...options },
  );
}

test("maxRounds defaults to one staged pass and converges a cascade when raised", () => {
  withHandle(cascade(), (one) => {
    assert.equal(one.scrub("G"), "XY", "one round is the single pass every earlier release ran");
  });
  withHandle(cascade({ maxRounds: 2 }), (two) => {
    assert.equal(two.scrub("G"), "abcdefghijkl");
    assert.equal(two.scrubFolded("G"), "abcdefghijkl");
    assert.equal(two.contains("G"), true);
    const report = two.scrubReport("G");
    assert.equal(report.text, "abcdefghijkl");
    assert.deepEqual(two.findSpans("G"), report.spans);
    assert.deepEqual(two.findSpansFolded("G"), report.spans);
    assert.equal(report.counts.grow, 1);
    assert.equal(report.counts.expand, 1);
  });
});

test("a scan that never converges refuses with round_limit_exceeded", () => {
  withHandle(pingPong(), (throwing) => {
    // Original-coordinate inspection never starts the multi-round splice.
    const inputOnly = [{ rule: "forward", label: "forward", start: 0, end: 1 }];
    assert.deepEqual(throwing.findSpans("a", false), inputOnly);
    assert.deepEqual(throwing.findSpansFolded("a", { resolveOverlaps: false }), inputOnly);
    assert.deepEqual(throwing.matchedLabels("a"), ["forward"]);
    assert.deepEqual(throwing.matchedLabelsFolded("a"), ["forward"]);
    refused("round_limit_exceeded", () => throwing.scrub("a"));
    refused("round_limit_exceeded", () => throwing.scrubFolded("a"));
    refused("round_limit_exceeded", () => throwing.scrubReport("a"));
    refused("round_limit_exceeded", () => throwing.findSpans("a"));
    refused("round_limit_exceeded", () => throwing.findSpansFolded("a"));
  });
  withHandle(
    pingPong({ onLimitExceeded: "redact", overflowReplacement: "[overflow]" }),
    (redacted) => {
      // A scrub answers the compiled overflow replacement, and the fire predicate is
      // the single-input inspection that never runs a second round.
      assert.equal(redacted.scrub("a"), "[overflow]");
      assert.equal(redacted.scrubFolded("a"), "[overflow]");
      assert.equal(redacted.contains("a"), true);
      assert.equal(redacted.containsFolded("a"), true);
      // A report can never be fabricated from a text the engine could not settle.
      refused("round_limit_exceeded", () => redacted.scrubReport("a"));
      refused("round_limit_exceeded", () => redacted.findSpans("a"));
      refused("round_limit_exceeded", () => redacted.findSpansFolded("a"));
    },
  );
});

test("maxRounds refuses a null or a value outside one to thirty-two", () => {
  // An explicit `null` and a non-finite number are both refusals rather than the `1`
  // default: JSON writes a non-finite number as `null`, and one round is exactly the
  // answer a caller who asked for more must not get silently.
  for (const maxRounds of [null, 0, 33, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, "2"]) {
    refused("invalid_spec", () => CompiledRedactor.fromRules([], { maxRounds }));
  }
  for (const maxRounds of [1, 32]) {
    withHandle(CompiledRedactor.fromRules([], { maxRounds }), (redactor) => {
      assert.equal(redactor.scrub("ok"), "ok");
    });
  }
  refused("invalid_spec", () =>
    CompiledRedactor.fromJson(JSON.stringify({ rules: [], max_rounds: null })),
  );
  refused("invalid_spec", () =>
    CompiledRedactor.fromJson(JSON.stringify({ rules: [], max_rounds: 0 })),
  );
});

test("a builder rule and the equivalent literal spec are interchangeable", () => {
  const text = "key sk-abc12345 ?password=hunter2 dob 02/29/2024";
  withHandle(
    CompiledRedactor.fromRules([
      Rule.prefix("sk", ["sk-"], { minTail: 4, replace: Replace.literal("<key>") }),
      Rule.kv("password", ["password"], { replace: Replace.maskCapture() }),
      Rule.segment("date", [Seg.literal("02/29/2024")], { replace: Replace.drop() }),
    ]),
    (built) => {
      // The same rule set as the portable document a Python service stores or emits.
      withHandle(
        CompiledRedactor.fromJson(
          JSON.stringify({
            rules: [
              {
                kind: "prefix",
                name: "sk",
                prefixes: ["sk-"],
                min_tail: 4,
                replace: { mode: "literal", value: "<key>" },
              },
              {
                kind: "kv",
                name: "password",
                keys: ["password"],
                replace: { mode: "mask_capture" },
              },
              {
                kind: "segment",
                name: "date",
                segments: [{ kind: "literal", value: "02/29/2024" }],
                replace: { mode: "drop" },
              },
            ],
          }),
        ),
        (literal) => {
          assert.equal(built.scrub(text), literal.scrub(text));
          assert.equal(built.scrub(text), "key <key> ?password=*** dob ");
          assert.deepEqual(built.scrubReport(text), literal.scrubReport(text));
          assert.deepEqual(built.findSpans(text), literal.findSpans(text));
          assert.deepEqual(
            built.findSpans(text).map((span) => span.rule),
            ["sk", "password", "date"],
          );
        },
      );
    },
  );
});

test("the segment builders emit documents the engine compiles", () => {
  withHandle(
    CompiledRedactor.fromRules([
      // `part (delim part)*`: at least two dot-separated digit groups.
      Rule.segment("version", [Seg.delimited(".", "digits", { minParts: 2, maxParts: 4 })], {
        leftBoundary: "none",
        rightBoundary: "none",
      }),
      // A bounded repetition separated by `-`.
      Rule.segment("pair", [Seg.repeat(Seg.literal("ab"), { min: 1, max: 3, sep: "-" })], {
        leftBoundary: "none",
        rightBoundary: "none",
      }),
      // A caller-defined ASCII class.
      Rule.segment("custom", [Seg.run({ chars: "abc-" }, { min: 8 })], {
        leftBoundary: "none",
        rightBoundary: "none",
      }),
    ]),
    (redactor) => {
      assert.equal(redactor.scrub("v1.2.3 end"), "v*** end");
      assert.equal(redactor.scrub("v1 end"), "v1 end", "one part is below the minimum");
      assert.equal(redactor.scrub("ab-ab-ab x"), "*** x");
      assert.equal(redactor.scrub("zz abc-abc-abc-abc zz"), "zz *** zz");
      assert.equal(redactor.scrub("zz xyz zz"), "zz xyz zz", "a shorter run is below the minimum");
    },
  );
});

test("every replacement builder reaches the engine", () => {
  const text = "key sk-abc12345 end";
  const scrubWith = (replace) =>
    withHandle(
      CompiledRedactor.fromRules([
        Rule.prefix("rk", ["sk-"], { minTail: 4, label: "api key", replace }),
      ]),
      (redactor) => redactor.scrub(text),
    );

  assert.equal(scrubWith(Replace.literal("<x>")), "key <x> end");
  assert.equal(
    scrubWith(Replace.template("<{rule}:{label}>")),
    "key <rk:api key> end",
    "a template sees the rule's name and label",
  );
  assert.equal(scrubWith(Replace.drop()), "key  end");
  assert.equal(
    scrubWith(Replace.maskCapture("###")),
    "key sk-### end",
    "mask_capture keeps the frame and replaces the captured tail",
  );
  assert.match(scrubWith(Replace.token("pfx")), /^key pfx~[0-9a-f]{12} end$/);
});

test("the salt option is the digest tag token replacements use", () => {
  const text = "sk-abc12345";
  const scrubbedWith = (salt) =>
    withHandle(
      CompiledRedactor.fromRules(
        [Rule.prefix("rk", ["sk-"], { minTail: 4, replace: Replace.token("pfx") })],
        { salt },
      ),
      (redactor) => redactor.scrub(text),
    );

  assert.equal(scrubbedWith("tag"), scrubbedWith("tag"), "the same secret and salt agree");
  assert.notEqual(scrubbedWith("tag"), scrubbedWith("other"), "another salt changes the digest");
  assert.notEqual(scrubbedWith("tag"), scrubbedWith(undefined), "absent takes the default tag");
  assert.equal(scrubbedWith(null), scrubbedWith(undefined), "explicit null takes the default tag");
});

test("null options bags default cleanly and non-object options fail with invalid_argument", () => {
  assert.deepEqual(Rule.builtin("b", "log:jwt_tokens", null), Rule.builtin("b", "log:jwt_tokens"));
  assert.deepEqual(Rule.prefix("p", ["sk-"], null), Rule.prefix("p", ["sk-"]));
  assert.deepEqual(Rule.segment("s", [Seg.literal("a", null)], null), Rule.segment("s", [Seg.literal("a")]));
  assert.deepEqual(Rule.context("c", ["dob"], [Seg.digits(4, 4, null)], null), Rule.context("c", ["dob"], [Seg.digits(4, 4)]));
  assert.deepEqual(Rule.kv("k", ["password"], null), Rule.kv("k", ["password"]));
  assert.deepEqual(Rule.url("u", null), Rule.url("u"));
  assert.deepEqual(Seg.run("digits", null), Seg.run("digits"));
  assert.deepEqual(Seg.delimited(".", "digits", null), Seg.delimited(".", "digits"));

  withHandle(CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })], null), (redactor) => {
    assert.equal(redactor.scrub("sk-abc12345"), "***");
  });
  withHandle(CompiledKeyMatcher.fromKeys(["token"], null), (matcher) => {
    assert.equal(matcher.isSensitive("x.token"), true);
  });

  for (const invalid of [42, "opts", [], true]) {
    refused("invalid_argument", () => CompiledRedactor.fromRules([], invalid));
    refused("invalid_argument", () => CompiledKeyMatcher.fromKeys(["token"], invalid));
    refused("invalid_argument", () => Rule.builtin("b", "log:jwt_tokens", invalid));
    refused("invalid_argument", () => Rule.prefix("p", ["sk-"], invalid));
    refused("invalid_argument", () => Rule.segment("s", [], invalid));
    refused("invalid_argument", () => Rule.context("c", [], [], invalid));
    refused("invalid_argument", () => Rule.kv("k", [], invalid));
    refused("invalid_argument", () => Rule.url("u", invalid));
    refused("invalid_argument", () => Seg.literal("a", invalid));
    refused("invalid_argument", () => Seg.run("digits", invalid));
    refused("invalid_argument", () => Seg.digits(4, 4, invalid));
    refused("invalid_argument", () => Seg.delimited(".", "digits", invalid));
    refused("invalid_argument", () => Seg.repeat(Seg.literal("a"), invalid));
  }
  refused("invalid_argument", () => Seg.repeat(Seg.literal("a"), null));
  refused("invalid_argument", () => Seg.repeat(Seg.literal("a"), undefined));
});

test("a built-in rule's allowlist filters its own matches", () => {
  // Every rule kind carries the exemption lists, `builtin` included: they filter the
  // rule's own matches, and the builder emits them for a built-in rule just as it does
  // for the other kinds.
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("jwt", "log:jwt_tokens", { allowExact: [JWT], allowCaseInsensitive: true }),
    ]),
    (redactor) => {
      assert.equal(
        redactor.scrub(`auth=${JWT}`),
        `auth=${JWT}`,
        "an allowlisted value is left alone",
      );
      assert.equal(redactor.scrub("auth=nope"), "auth=nope");
    },
  );
  // The portable document spelling of the same rule, and the one flag whose `null`
  // is a config error rather than a default.
  withHandle(
    CompiledRedactor.fromJson(
      JSON.stringify({ rules: [{ kind: "builtin", name: "jwt", builtin: "log:jwt_tokens" }] }),
    ),
    (redactor) => {
      assert.equal(redactor.scrub(`auth=${JWT}`), "auth=***");
    },
  );
  refused(
    "invalid_spec",
    () =>
      CompiledRedactor.fromJson(
        JSON.stringify({
          rules: [
            { kind: "kv", name: "kv", keys: ["password"], allow_case_insensitive: null },
          ],
        }),
      ),
  );
});

test("an explicit null allowCaseInsensitive from a rule builder fails with invalid_spec", () => {
  const nullFlag = { allowCaseInsensitive: null };
  for (const rule of [
    Rule.builtin("b", "log:jwt_tokens", nullFlag),
    Rule.prefix("p", ["sk-"], nullFlag),
    Rule.segment("s", [Seg.literal("abc")], nullFlag),
    Rule.literals("l", ["abc"], nullFlag),
    Rule.context("c", ["dob"], [Seg.digits(8)], nullFlag),
    Rule.kv("k", ["password"], nullFlag),
    Rule.url("u", nullFlag),
  ]) {
    assert.equal(rule.allow_case_insensitive, null);
    refused("invalid_spec", () => CompiledRedactor.fromRules([rule]));
  }

  // A literals rule's own case flag is strict the same way: an explicit null
  // is refused rather than read as `false`.
  const nullCase = Rule.literals("l", ["abc"], { caseInsensitive: null });
  assert.equal(nullCase.case_insensitive, null);
  refused("invalid_spec", () => CompiledRedactor.fromRules([nullCase]));
});

// --- policy and replacement ----------------------------------------------

test("allowlist and validator rejections never hide an overlapping secret", () => {
  // An allowlisted high-priority candidate must not suppress the secret inside it.
  withHandle(
    CompiledRedactor.fromRules([
      Rule.prefix("outer", ["aa-"], {
        minTail: 4,
        priority: 10,
        allowPrefixes: ["aa-AAAA"],
        replace: Replace.literal("[outer]"),
      }),
      Rule.prefix("inner", ["secret"], { minTail: 5, leftBoundary: "word" }),
    ]),
    (allowlisted) => {
      assert.equal(allowlisted.scrub("aa-AAAA-secret12345"), "aa-AAAA-***");
    },
  );

  // The allowlist itself is real: the same candidate alone stays in clear.
  withHandle(
    CompiledRedactor.fromRules([
      Rule.prefix("sk", ["sk-"], { minTail: 4, allowExact: ["sk-public"] }),
    ]),
    (allowed) => {
      assert.equal(allowed.scrub("sk-public sk-secret99"), "sk-public ***");
    },
  );

  // A validator that rejects a candidate cannot suppress the secret under it either.
  withHandle(
    CompiledRedactor.fromRules([
      Rule.prefix("outer", ["abcdefgh-"], {
        minTail: 4,
        priority: 10,
        validator: "luhn",
        replace: Replace.literal("[outer]"),
      }),
      Rule.prefix("inner", ["secret"], { minTail: 3, leftBoundary: "word" }),
    ]),
    (validated) => {
      assert.equal(validated.scrub("abcdefgh-secret123"), "abcdefgh-***");
    },
  );

  // And a validator that accepts a real Luhn number still redacts it.
  withHandle(
    CompiledRedactor.fromRules([
      Rule.segment("card", [Seg.digits(16, undefined, { capture: true })], {
        validator: "luhn",
      }),
    ]),
    (card) => {
      assert.equal(card.scrub("card 4111111111111111 end"), "card *** end");
      assert.equal(card.scrub("card 4111111111111112 end"), "card 4111111111111112 end");
    },
  );
});

test("a partial overlap merges fail-closed, and the unresolved view shows both", () => {
  withHandle(
    CompiledRedactor.fromRules([
      Rule.segment("outer", [Seg.literal("abcdefghij")], {
        leftBoundary: "none",
        rightBoundary: "none",
        priority: 10,
        replace: Replace.literal("<A>"),
      }),
      Rule.segment("inner", [Seg.literal("fghijklmno")], {
        leftBoundary: "none",
        rightBoundary: "none",
        replace: Replace.literal("<B>"),
      }),
    ]),
    (redactor) => {
      assert.equal(redactor.scrub("abcdefghijklmno!"), "<A>!");
      assert.deepEqual(redactor.scrubReport("abcdefghijklmno!").counts, { outer: 1 });
      assert.deepEqual(redactor.findSpans("abcdefghijklmno!"), [
        { rule: "outer", label: "outer", start: 0, end: 15 },
      ]);
      assert.deepEqual(redactor.findSpans("abcdefghijklmno!", false), [
        { rule: "outer", label: "outer", start: 0, end: 10 },
        { rule: "inner", label: "inner", start: 5, end: 15 },
      ]);
    },
  );
});

test("report spans and findSpans are UTF-16 offsets, exact after an astral scalar", () => {
  withHandle(CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]), (redactor) => {
    const text = "🔐 sk-abc12345";

    const report = redactor.scrubReport(text);
    assert.equal(report.text, "🔐 ***");
    assert.deepEqual(report.counts, { sk: 1 });
    assert.equal(report.spans.length, 1);
    const [span] = report.spans;
    assert.equal(text.slice(span.start, span.end), "sk-abc12345");
    assert.deepEqual(redactor.findSpans(text), report.spans);

    assert.equal(redactor.contains(text), true);
    assert.equal(redactor.contains("nothing here"), false);
  });
});

test("same-value context alternatives preserve JSON frames with UTF-16 spans", () => {
  const arrayChars =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789=;/ _.-";
  const arrayContext = (name, priority, peel) => {
    const valueSegments = [
      Seg.literal(' ["'),
      Seg.repeat(Seg.run({ chars: arrayChars }, { min: 1, maximal: true }), {
        min: 1,
        max: 16,
        sep: '", "',
      }),
      Seg.literal('"]'),
    ];
    if (peel) {
      valueSegments.push(Seg.run("non_ws_delim", { min: 1, max: 1 }));
    }
    return Rule.context(name, ['set-cookie"', 'x-api-key"'], valueSegments, {
      priority,
      sepChars: ":",
      maxSepBytes: 1,
      leftBoundary: "word",
      rightBoundary: "word",
      redactTarget: "value",
      replace: Replace.literal(' "***"'),
    });
  };
  withHandle(
    CompiledRedactor.fromRules([
      arrayContext("full_array", 4, false),
      arrayContext("prefix_peel", 3, true),
    ]),
    (redactor) => {
      const text = '🔐 {"set-cookie": ["session=abc; Path=/"]}';
      const expected = '🔐 {"set-cookie": "***"}';
      assert.equal(redactor.scrub(text), expected);
      const report = redactor.scrubReport(text);
      assert.equal(report.text, expected);
      assert.deepEqual(report.counts, { full_array: 1 });
      assert.deepEqual(report.spans, [
        { rule: "full_array", label: "full_array", start: 5, end: 41 },
      ]);
      assert.equal(text.slice(5, 41), 'set-cookie": ["session=abc; Path=/\"]');
      assert.deepEqual(redactor.findSpans(text), report.spans);
      assert.equal(redactor.contains(text), true);
      assert.deepEqual(redactor.matchedLabels(text), ["full_array", "prefix_peel"]);

      const invisible = '🔐 {"\u200bset-cookie": ["session=abc; Path=/"]}';
      const expectedInvisible = '🔐 {"\u200bset-cookie": "***"}';
      assert.equal(redactor.scrub(invisible), expectedInvisible);
      assert.equal(redactor.scrubFolded(invisible, "ascii_printable"), expectedInvisible);
      assert.equal(redactor.containsFolded(invisible, "ascii_printable"), true);
      assert.deepEqual(redactor.findSpansFolded(invisible, { mode: "ascii_printable" }), [
        { rule: "full_array", label: "full_array", start: 5, end: 42 },
      ]);
      assert.equal(
        invisible.slice(5, 42),
        '\u200bset-cookie": ["session=abc; Path=/\"]',
      );
    },
  );
});

test("compiled report counts preserve a rule named __proto__", () => {
  withHandle(
    CompiledRedactor.fromRules([Rule.prefix("__proto__", ["sk-"], { minTail: 4 })]),
    (redactor) => {
      const report = redactor.scrubReport("sk-abc12345");
      assert.equal(Object.hasOwn(report.counts, "__proto__"), true);
      assert.equal(report.counts["__proto__"], 1);
      assert.deepEqual(report.counts, JSON.parse('{"__proto__":1}'));
    },
  );
});

test("scrubFolded detects through an invisible scalar and splices the original", () => {
  withHandle(CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]), (redactor) => {
    // The zero-width space hides the tail from a raw scan; the fold reveals it, and the
    // original text is what gets redacted.
    assert.equal(redactor.scrub("sk-\u200babc12345"), "sk-\u200babc12345");
    assert.equal(redactor.scrubFolded("sk-\u200babc12345"), "***");
    assert.equal(redactor.scrubFolded("sk-\u200babc12345", "ascii_printable"), "***");
  });
});

test("containsFolded detects through an invisible scalar without splicing", () => {
  withHandle(CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]), (redactor) => {
    assert.equal(redactor.contains("sk-\u200babc12345"), false, "the raw scan cannot see past it");
    assert.equal(redactor.containsFolded("sk-\u200babc12345"), true);
    assert.equal(redactor.containsFolded("sk-\u200babc12345", "ascii_printable"), true);
    assert.equal(redactor.containsFolded("sk-\u034fabc12345", "default_ignorable"), true);
    assert.equal(
      redactor.containsFolded("sk-\u034fabc12345", "minimal"),
      false,
      "U+034F is Default Ignorable but is outside the minimal set",
    );
    assert.equal(redactor.containsFolded("nothing \u200bhere"), false);
    assert.equal(redactor.containsFolded("sk-ab"), false);
    assert.equal(redactor.containsFolded(""), false);
  });

  // The fire predicate, not a text difference: a replacement that reproduces the
  // match leaves the text unchanged while the rule demonstrably fires.
  withHandle(
    CompiledRedactor.fromRules([
      Rule.prefix("same", ["sk-"], { minTail: 4, replace: Replace.literal("sk-abc12345") }),
    ]),
    (reproducing) => {
      assert.equal(reproducing.scrubFolded("sk-abc12345"), "sk-abc12345");
      assert.equal(reproducing.containsFolded("sk-abc12345"), true);
    },
  );

  // The non-identity lane answers the fire predicate too: the fold reveals a
  // candidate, then the replacement reproduces the original evasive source.
  // An output-vs-input comparison would wrongly report no fire here.
  const evasive = "sk-\u200babc12345";
  withHandle(
    CompiledRedactor.fromRules([
      Rule.prefix("same", ["sk-"], { minTail: 4, replace: Replace.literal(evasive) }),
    ]),
    (reproducing) => {
      assert.equal(reproducing.scrubFolded(evasive, "ascii_printable"), evasive);
      assert.equal(reproducing.containsFolded(evasive, "ascii_printable"), true);
    },
  );
});

test("containsFolded validates the folded capture", () => {
  withHandle(
    CompiledRedactor.fromRules([
      Rule.segment("card", [Seg.digits(16, 16)], {
        leftBoundary: "none",
        rightBoundary: "none",
        validator: "luhn",
        replace: Replace.drop(),
      }),
    ]),
    (redactor) => {
      // Folding rejoins the Luhn-valid run, so the validator reads the folded
      // capture and the original evasive span is what gets spliced.
      const evasive = "4111111111111\u200b111";
      assert.equal(redactor.scrub(evasive), evasive);
      assert.equal(redactor.scrubFolded(evasive, "ascii_printable"), "");
      assert.equal(redactor.containsFolded(evasive, "ascii_printable"), true);
      const [span] = redactor.findSpansFolded(evasive, { mode: "ascii_printable" });
      assert.deepEqual([span.start, span.end], [0, evasive.length]);

      // The folded-invalid control: the same shape with a wrong check digit
      // matches the rule and is rejected on the folded bytes.
      const invalid = "4111111111111\u200b112";
      assert.equal(redactor.scrubFolded(invalid, "ascii_printable"), invalid);
      assert.equal(redactor.containsFolded(invalid, "ascii_printable"), false);

      // Mode isolation: U+2063 is Default Ignorable but outside the minimal
      // set, so only the modes that drop it reveal the run.
      const split = "4111\u2063888888881881";
      assert.equal(redactor.containsFolded(split, "minimal"), false);
      assert.equal(redactor.containsFolded(split, "default_ignorable"), true);
    },
  );
});

test("folded lane validators match a card split by invisibles", () => {
  withHandle(
    CompiledRedactor.fromRules([
      Rule.prefix("card", ["ACM-"], {
        minTail: 16,
        tailCharset: "digits",
        leftBoundary: "none",
        rightBoundary: "none",
        validator: "luhn",
        replace: Replace.maskCapture(),
      }),
    ]),
    (redactor) => {
      for (const text of [
        "ACM-4012\u200b8888\u200b8888\u200b1881",
        "ACM-\u200b4012888888881881",
      ]) {
        assert.equal(redactor.scrub(text), text, "the raw lane cannot match");
        assert.equal(redactor.containsFolded(text, "nfkc_default_ignorable"), true, text);
        assert.equal(redactor.scrubFolded(text, "nfkc_default_ignorable"), "ACM-***", text);
        for (const resolveOverlaps of [true, false]) {
          const spans = redactor.findSpansFolded(text, {
            mode: "nfkc_default_ignorable",
            resolveOverlaps,
          });
          assert.deepEqual(
            spans.map((span) => [span.start, span.end]),
            [[0, text.length]],
            `${JSON.stringify(text)} resolve=${resolveOverlaps}`,
          );
        }
      }
    },
  );
});

test("folded lanes do not share validator memoization", () => {
  // The raw and folded lanes hold different bytes at the same offsets. A
  // shared scan would replay the folded verdict for the raw capture and
  // report a raw span that no rule validated.
  withHandle(
    CompiledRedactor.fromRules([
      Rule.prefix("sk", ["sk-"], {
        minTail: 1,
        maxTail: 5,
        tailCharset: "non_ws_delim",
        validator: "has_digit",
      }),
    ]),
    (redactor) => {
      const text = "sk-a\u200ba111";
      const spans = redactor.findSpansFolded(text, {
        mode: "minimal",
        resolveOverlaps: false,
      });
      assert.deepEqual(
        spans.map((span) => [span.start, span.end]),
        [[0, text.length]],
      );
    },
  );

  withHandle(
    CompiledRedactor.fromRules([
      Rule.prefix("acm", ["ACM-"], {
        minTail: 1,
        maxTail: 16,
        tailCharset: "non_ws_delim",
        leftBoundary: "token",
        rightBoundary: "none",
        validator: "has_digit",
      }),
    ]),
    (redactor) => {
      const text = "ACM-\uff11\uff12\uff13\uff14abcdefghijkl";
      const spans = redactor.findSpansFolded(text, {
        mode: "nfkc_invisible",
        resolveOverlaps: false,
      });
      assert.deepEqual(
        spans.map((span) => [span.start, span.end]),
        [[0, text.length]],
      );
    },
  );
});

test("an allowlisted region outranks a nested valid card", () => {
  const card = (allowPrefixes) =>
    CompiledRedactor.fromRules([
      Rule.kv("card", ["password"], {
        keyMatch: "substring",
        anchors: [],
        quoteModes: ["unquoted"],
        allowPrefixes,
        validator: "luhn",
        replace: Replace.maskCapture(),
      }),
    ]);

  // A zero-width space hides the key from the raw lane and a fullwidth `=`
  // hides the nested pair, so only the folded lane sees either.
  const text = "pass\u200bword=vault:password\uff1d378282246310005";
  withHandle(card(["vault:"]), (exempt) => {
    assert.equal(exempt.contains(text), false);
    assert.equal(exempt.scrubFolded(text, "nfkc_default_ignorable"), text);
    assert.equal(exempt.containsFolded(text, "nfkc_default_ignorable"), false);
    assert.deepEqual(
      exempt.findSpansFolded(text, {
        mode: "nfkc_default_ignorable",
        resolveOverlaps: false,
      }),
      [],
    );
  });

  // Removing the allowlist reveals the nested card.
  withHandle(card([]), (revealed) => {
    assert.equal(revealed.containsFolded(text, "nfkc_default_ignorable"), true);
    assert.equal(
      revealed.scrubFolded(text, "nfkc_default_ignorable"),
      "pass\u200bword=vault:password\uff1d***",
    );
  });
});

test("a folded rejection never hides a raw survivor", () => {
  withHandle(
    CompiledRedactor.fromRules([
      Rule.prefix("card", ["ACM-"], {
        minTail: 16,
        tailCharset: "digits",
        leftBoundary: "none",
        rightBoundary: "none",
        validator: "luhn",
        replace: Replace.maskCapture(),
      }),
    ]),
    (redactor) => {
      // The raw lane accepts the 16 ASCII digits. The folded lane sees the
      // trailing fullwidth digit as a 17th digit and rejects, and the union
      // must still redact the raw span.
      const text = "ACM-4111888888881881\uff11";
      assert.equal(redactor.contains(text), true);
      assert.equal(redactor.containsFolded(text, "nfkc_invisible"), true);
      assert.equal(redactor.scrubFolded(text, "nfkc_invisible"), "ACM-***\uff11");
    },
  );
});

test("scrubFolded covers non-ASCII fragments at credential boundaries", () => {
  withHandle(
    CompiledRedactor.fromRules([
      Rule.context("bare_auth", ["bearer"], [Seg.run("non_ws_delim", { min: 16 })], {
        sepChars: " \t",
        validator: "has_digit",
      }),
    ]),
    (redactor) => {
      for (const value of ["tok1234567890abcdefé", "étok1234567890abcdef"]) {
        const text = `Bearer ${value}`;
        assert.equal(redactor.scrub(text), "Bearer ***");
        assert.equal(
          redactor.scrubFolded(text, "ascii_printable"),
          "Bearer ***",
          `the lossy fold left a fragment of ${value}`,
        );
      }
    },
  );
});

test("scrubFolded and containsFolded use the NFKC modes", () => {
  withHandle(
    CompiledRedactor.fromRules([
      Rule.prefix("sk", ["sk-"], { minTail: 4, tailCharset: "token_dot" }),
    ]),
    (redactor) => {
      // A fullwidth hyphen folds to the ASCII the rule's prefix scans for.
      assert.equal(redactor.scrub("sk－abc12345"), "sk－abc12345", "the raw lookalike misses");
      assert.equal(redactor.scrubFolded("sk－abc12345", "nfkc_invisible"), "***");
      assert.equal(redactor.containsFolded("sk－abc12345", "nfkc_invisible"), true);

      // U+3002 folds to `.` by default in the NFKC modes, so the token tail spans it.
      assert.equal(redactor.containsFolded("sk-ab。c12345", "nfkc_invisible"), true);
      assert.equal(
        redactor.containsFolded("sk-ab。c12345", "nfkc_invisible", undefined, false),
        false,
        "without the full-stop fold the token tail stops at U+3002",
      );

      // Only the renderless rule set folds the Turkish dotted I.
      assert.equal(redactor.containsFolded("sk-İbc12345", "nfkc_renderless"), true);
      assert.equal(redactor.containsFolded("sk-İbc12345", "nfkc_invisible"), false);
    },
  );
});

// Every fold mode `scrubFolded`/`containsFolded` accept. A token split by an
// evasion is revealed only by the modes that drop or fold that scalar.
const FOLD_MODES = [
  "minimal",
  "default_ignorable",
  "renderless",
  "ascii_printable",
  "nfkc_invisible",
  "nfkc_default_ignorable",
  "nfkc_renderless",
];

// Whether the `sk-` + six-character-tail rule fires in each mode. In UTF-16 a
// valid high+low pair is ONE astral scalar, so only the lossy `ascii_printable`
// skeleton drops it; a lone surrogate is non-printable and the modes that drop
// those reveal the token.
const FOLDED_AGREEMENT = [
  [
    "sk-\ud800abc12345",
    {
      minimal: false,
      default_ignorable: false,
      renderless: true,
      ascii_printable: true,
      nfkc_invisible: false,
      nfkc_default_ignorable: false,
      nfkc_renderless: true,
    },
  ],
  [
    "sk-\ud800\udc00abc12345",
    {
      minimal: false,
      default_ignorable: false,
      renderless: false,
      ascii_printable: true,
      nfkc_invisible: false,
      nfkc_default_ignorable: false,
      nfkc_renderless: false,
    },
  ],
  [
    "sk-\u3164abc12345",
    {
      minimal: false,
      default_ignorable: true,
      renderless: true,
      ascii_printable: true,
      nfkc_invisible: false,
      nfkc_default_ignorable: true,
      nfkc_renderless: true,
    },
  ],
  [
    "sk-\u2800abc12345",
    {
      minimal: false,
      default_ignorable: false,
      renderless: true,
      ascii_printable: true,
      nfkc_invisible: false,
      nfkc_default_ignorable: false,
      nfkc_renderless: true,
    },
  ],
  [
    "sk-\x00abc12345",
    {
      minimal: false,
      default_ignorable: false,
      renderless: true,
      ascii_printable: true,
      nfkc_invisible: false,
      nfkc_default_ignorable: false,
      nfkc_renderless: true,
    },
  ],
  [
    "sk-ab\u0130cdef12",
    {
      minimal: false,
      default_ignorable: false,
      renderless: false,
      ascii_printable: true,
      nfkc_invisible: false,
      nfkc_default_ignorable: false,
      nfkc_renderless: true,
    },
  ],
  [
    "sk-ab\u0131cdef12",
    {
      minimal: false,
      default_ignorable: false,
      renderless: false,
      ascii_printable: true,
      nfkc_invisible: false,
      nfkc_default_ignorable: false,
      nfkc_renderless: true,
    },
  ],
  [
    "sk-abc12345",
    Object.fromEntries(FOLD_MODES.map((mode) => [mode, true])),
  ],
  [
    "nothing here",
    Object.fromEntries(FOLD_MODES.map((mode) => [mode, false])),
  ],
];

test("folded fire, scrub, and label classifications agree in all seven fold modes", () => {
  withHandle(CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 6 })]), (redactor) => {
    withHandle(CompiledRedactor.fromRules([]), (noRules) => {
      for (const [text, firesByMode] of FOLDED_AGREEMENT) {
        for (const mode of FOLD_MODES) {
          const label = `${JSON.stringify(text)} in ${mode}`;
          // The no-rule redactor's fold is the no-splice reference: the argument,
          // or its 1:1 neutralization on the lone-surrogate lane. An output
          // difference can therefore only be a splice.
          const unchanged = noRules.scrubFolded(text, mode);
          const fires = redactor.containsFolded(text, mode);
          const scrubbed = redactor.scrubFolded(text, mode);
          const labels = redactor.matchedLabelsFolded(text, { mode });
          const expected = [
            ...new Set(
              redactor
                .findSpansFolded(text, { mode, resolveOverlaps: false })
                .map((span) => span.label),
            ),
          ].sort();
          assert.equal(fires, firesByMode[mode], label);
          assert.equal(scrubbed !== unchanged, fires, label);
          assert.deepEqual(labels, expected, label);
          assert.equal(labels.length > 0, fires, label);
          if (fires) assert.equal(scrubbed, "***", label);
        }
      }
    });
  });
});

test("containsFolded answers a validator rejection the same way in all seven fold modes", () => {
  withHandle(
    CompiledRedactor.fromRules(
      [Rule.prefix("sk", ["sk-"], { minTail: 6, validator: "has_digit" })],
    ),
    (redactor) => {
      for (const mode of FOLD_MODES) {
        assert.equal(redactor.containsFolded("sk-abcdefgh", mode), false, mode);
        assert.equal(redactor.scrubFolded("sk-abcdefgh", mode), "sk-abcdefgh", mode);
        assert.deepEqual(redactor.matchedLabelsFolded("sk-abcdefgh", { mode }), [], mode);
        assert.equal(redactor.containsFolded("sk-abc12345", mode), true, mode);
        assert.equal(redactor.scrubFolded("sk-abc12345", mode), "***", mode);
        assert.deepEqual(redactor.matchedLabelsFolded("sk-abc12345", { mode }), ["sk"], mode);
      }
    },
  );
});

test("folded scans separate exceeded valid limits from invalid ones", () => {
  withHandle(CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]), (redactor) => {
    refused("char_limit_exceeded", () => redactor.scrubFolded("abcdef", "ascii_printable", 2));
    refused("char_limit_exceeded", () => redactor.scrubFolded("a", "ascii_printable", 0));
    assert.equal(redactor.scrubFolded("", "ascii_printable", 0), "");
    assert.equal(redactor.scrubFolded("sk-abc12345", "ascii_printable", 64), "***");
    assert.equal(
      redactor.scrubFolded("abc", "ascii_printable", 2 ** 32 - 1),
      "abc",
      "u32::MAX itself remains a valid limit",
    );

    for (const maxChars of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53, 2 ** 32]) {
      refused("invalid_argument", () =>
        redactor.scrubFolded("abcdef", "ascii_printable", maxChars),
      );
    }
    for (const mode of ["nope", "MINIMAL"]) {
      refused("invalid_mode", () => redactor.scrubFolded("abcdef", mode));
    }
    for (const mode of ["minimal", "renderless", "ascii_printable"]) {
      refused("invalid_argument", () => redactor.scrubFolded("abcdef", mode, undefined, true));
    }

    // containsFolded takes the same mode and limit, and refuses them the same way.
    refused("char_limit_exceeded", () => redactor.containsFolded("abcdef", "ascii_printable", 2));
    assert.equal(redactor.containsFolded("", "ascii_printable", 0), false);
    assert.equal(redactor.containsFolded("sk-abc12345", "ascii_printable", 64), true);
    for (const maxChars of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53, 2 ** 32]) {
      refused("invalid_argument", () =>
        redactor.containsFolded("abcdef", "ascii_printable", maxChars),
      );
    }
    for (const mode of ["nope", "MINIMAL"]) {
      refused("invalid_mode", () => redactor.containsFolded("abcdef", mode));
    }
    for (const mode of ["minimal", "renderless", "ascii_printable"]) {
      refused("invalid_argument", () => redactor.containsFolded("abcdef", mode, undefined, true));
    }
  });
});

test("folded scans reject non-boolean foldFullstop, including explicit null", () => {
  withHandle(CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]), (redactor) => {
    for (const invalid of [null, "yes", 1]) {
      refused("invalid_argument", () =>
        redactor.scrubFolded("abcdef", "nfkc_invisible", undefined, invalid),
      );
      refused("invalid_argument", () =>
        redactor.containsFolded("abcdef", "nfkc_invisible", undefined, invalid),
      );
      refused("invalid_argument", () =>
        redactor.matchedLabelsFolded("abcdef", {
          mode: "nfkc_invisible",
          foldFullstop: invalid,
        }),
      );
    }
  });
});

test("matchedLabels classifies what fired without building a report", () => {
  withHandle(
    CompiledRedactor.fromRules([
      Rule.prefix("sk", ["sk-"], { minTail: 4, label: "credential" }),
      Rule.kv("password", ["password"], { label: "credential" }),
      Rule.builtin("jwt", "log:jwt_tokens", { label: "token" }),
    ]),
    (redactor) => {
      const jwt = `eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.${"A".repeat(43)}`;
      // Two rules share one label, so the classification names it once.
      assert.deepEqual(redactor.matchedLabels(`account=sk-abc12345&password=hunter2`), [
        "credential",
      ]);
      assert.deepEqual(redactor.matchedLabels(jwt), ["token"]);
      assert.deepEqual(redactor.matchedLabels("nothing sensitive here"), []);
      // The label set is the labels `findSpans` reports without overlap
      // resolution, and empty exactly when `contains` is false.
      const mixed = `account=sk-abc12345 ${jwt}`;
      const expected = [
        ...new Set(redactor.findSpans(mixed, false).map((span) => span.label)),
      ].sort();
      assert.deepEqual(redactor.matchedLabels(mixed), expected);
      assert.deepEqual(redactor.matchedLabels(mixed).length > 0, redactor.contains(mixed));
      // A label classifies where `counts` accounts per rule name.
      assert.deepEqual(Object.keys(redactor.scrubReport("account=sk-abc12345").counts), ["sk"]);
    },
  );
});

test("matchedLabelsFolded classifies both lanes without splicing", () => {
  withHandle(
    CompiledRedactor.fromRules([
      Rule.prefix("cennan_pat", ["w-"], { minTail: 32, tailCharset: "token_dot" }),
    ]),
    (redactor) => {
      const token = `w-\u200b${"a".repeat(32)}`;
      assert.deepEqual(redactor.matchedLabels(token), []);
      assert.deepEqual(redactor.matchedLabelsFolded(token, { mode: "ascii_printable" }), [
        "cennan_pat",
      ]);
      // A valid foldFullstop option reaches the folded classification: NFKC's
      // default reveals this token, while opting out leaves U+3002 intact.
      const fullstop = `w-ab\u3002${"a".repeat(29)}`;
      assert.deepEqual(redactor.matchedLabelsFolded(fullstop, { mode: "nfkc_invisible" }), [
        "cennan_pat",
      ]);
      assert.deepEqual(
        redactor.matchedLabelsFolded(fullstop, { mode: "nfkc_invisible", foldFullstop: false }),
        [],
      );
      for (const text of [token, "nothing", ""]) {
        assert.equal(
          redactor.matchedLabelsFolded(text).length > 0,
          redactor.containsFolded(text),
          text,
        );
      }
      // An incoherent fold option is refused before any text is scanned.
      refused("invalid_mode", () => redactor.matchedLabelsFolded("x", { mode: "nope" }));
      refused("invalid_argument", () => redactor.matchedLabelsFolded("x", { maxChars: -1 }));
    },
  );
});

test("maxSpans refuses the scan instead of truncating the answer", () => {
  withHandle(
    CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })], { maxSpans: 1 }),
    (redactor) => {
      assert.equal(redactor.scrub("sk-abc12345"), "***");
      refused("span_limit_exceeded", () => redactor.scrub("sk-abc12345 sk-def67890"));
      refused("span_limit_exceeded", () => redactor.findSpans("sk-abc12345 sk-def67890"));
      refused("span_limit_exceeded", () => redactor.scrubReport("sk-abc12345 sk-def67890"));
    },
  );
});

test("maxInputChars short-circuits oversized text before any WASM copy", () => {
  withHandle(
    CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })], {
      maxInputChars: 8,
    }),
    (redactor) => {
      // `🔐sk-abcd` is eight Unicode scalars in nine UTF-16 code units: the cap
      // counts scalars, as `maxChars` does.
      assert.equal(redactor.scrub("🔐sk-abcd"), "🔐***");
      const over = "sk-abcdef";
      for (const call of [
        () => redactor.scrub(over),
        () => redactor.contains(over),
        () => redactor.matchedLabels(over),
        () => redactor.matchedLabelsFolded(over),
        () => redactor.findSpans(over),
        () => redactor.scrubReport(over),
        () => redactor.scrubFolded(over),
        () => redactor.containsFolded(over),
        () => redactor.findSpansFolded(over),
      ]) {
        refused("input_limit_exceeded", call);
      }
    },
  );

  // A rule-free redactor is the identity within its cap and enforces it too.
  withHandle(CompiledRedactor.fromRules([], { maxInputChars: 2 }), (redactor) => {
    assert.equal(redactor.scrub(""), "");
    // The narrow band `cap < length <= cap * 2` walks scalars: a valid pair is
    // one scalar, a lone surrogate is one, and four ASCII units cannot fit.
    assert.equal(redactor.scrub("🔐"), "🔐");
    assert.equal(redactor.scrub("🔐a"), "🔐a");
    assert.equal(redactor.scrub("\ud800\ud800"), "\ufffd\ufffd");
    refused("input_limit_exceeded", () => redactor.scrub("🔐ab"));
    refused("input_limit_exceeded", () => redactor.scrub("\ud800\ud800\ud800"));
    // Past `2 * cap` code units the answer is O(1) without walking the text.
    refused("input_limit_exceeded", () => redactor.scrub("abcdef"));
  });

  // `cap = 0` accepts only the empty string.
  withHandle(CompiledRedactor.fromRules([], { maxInputChars: 0 }), (redactor) => {
    assert.equal(redactor.scrub(""), "");
    refused("input_limit_exceeded", () => redactor.scrub("a"));
  });
});

/**
 * The external-memory and RSS growth of one uncapped 48 MiB scrub in a fresh process.
 *
 * This process's compiled module is a single linear-memory instance whose earlier
 * scans leave grown pages reusable, so an in-process control can report a smaller
 * delta depending on what ran before it. A fresh process starts at the initial heap,
 * and the larger copy keeps headroom above the 32 MiB assertion even if a build
 * leaves some initial free heap.
 */
function freshProcessCopyGrowth() {
  const script = `
    import { CompiledRedactor } from "@azx-pbc/tors";
    const huge = "a".repeat(48 * 1024 * 1024);
    const redactor = CompiledRedactor.fromRules([]);
    const before = process.memoryUsage();
    const out = redactor.scrub(huge);
    const after = process.memoryUsage();
    redactor.free();
    console.log(JSON.stringify({
      external: after.external - before.external,
      rss: after.rss - before.rss,
      length: out.length,
    }));
  `;
  const run = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
    cwd: PACKAGE,
    encoding: "utf8",
    timeout: 60_000,
  });
  assert.equal(run.error, undefined, `the memory control did not finish: ${run.error?.message}`);
  assert.equal(run.status, 0, run.stderr);
  return JSON.parse(run.stdout);
}

test("maxInputChars refuses oversized text without growing WASM linear memory", () => {
  const huge = "a".repeat(32 * 1024 * 1024);
  const MiB = 1024 * 1024;
  withHandle(
    CompiledRedactor.fromRules([], { maxInputChars: 8, onLimitExceeded: "throw" }),
    (throwRedactor) => {
      withHandle(
        CompiledRedactor.fromRules([], { maxInputChars: 8, onLimitExceeded: "redact" }),
        (redactRedactor) => {
          const before = process.memoryUsage();

          for (const call of [
            () => throwRedactor.scrub(huge),
            () => throwRedactor.contains(huge),
            () => throwRedactor.findSpans(huge),
            () => throwRedactor.scrubReport(huge),
            () => throwRedactor.scrubFolded(huge),
            () => throwRedactor.containsFolded(huge),
            () => throwRedactor.findSpansFolded(huge),
          ]) {
            refused("input_limit_exceeded", call);
          }

          assert.equal(redactRedactor.scrub(huge), "***");
          assert.equal(redactRedactor.scrubFolded(huge), "***");
          assert.equal(redactRedactor.contains(huge), true);
          assert.equal(redactRedactor.containsFolded(huge), true);
          for (const call of [
            () => redactRedactor.findSpans(huge),
            () => redactRedactor.scrubReport(huge),
            () => redactRedactor.findSpansFolded(huge),
          ]) {
            refused("input_limit_exceeded", call);
          }

          const afterShortCircuit = process.memoryUsage();
          const shortCircuitExternal = afterShortCircuit.external - before.external;
          const shortCircuitRss = afterShortCircuit.rss - before.rss;
          assert.ok(
            shortCircuitExternal < 8 * MiB,
            `pre-WASM short-circuit grew external memory by ${(shortCircuitExternal / MiB).toFixed(1)} MiB`,
          );
          assert.ok(
            shortCircuitRss < 16 * MiB,
            `pre-WASM short-circuit grew RSS by ${(shortCircuitRss / MiB).toFixed(1)} MiB`,
          );

          // Positive control: crossing into WASM with a larger copy grows external
          // memory and RSS by at least 32 MiB. It runs in a fresh
          // process, because the compiled module is one linear-memory instance: pages
          // earlier scans left grown and reusable shrink this delta depending on what
          // ran before, which makes the same measurement flaky here.
          const control = freshProcessCopyGrowth();
          assert.ok(
            control.length >= huge.length,
            "the control copied less text than the oversized input",
          );
          assert.ok(
            control.external >= 32 * MiB,
            `expected a fresh-process WASM copy to grow external memory by >= 32 MiB, got ${(control.external / MiB).toFixed(1)} MiB`,
          );
          assert.ok(
            control.rss >= 32 * MiB,
            `expected a fresh-process WASM copy to grow RSS by >= 32 MiB, got ${(control.rss / MiB).toFixed(1)} MiB`,
          );
        },
      );
    },
  );
});

test("the redact policy answers fail-closed while span reports still refuse", () => {
  const rules = [Rule.prefix("sk", ["sk-"], { minTail: 4 })];
  withHandle(
    CompiledRedactor.fromRules(rules, {
      maxInputChars: 4,
      onLimitExceeded: "redact",
    }),
    (redactor) => {
      const over = "sk-abc12345";
      assert.equal(redactor.scrub(over), "***");
      assert.equal(redactor.scrubFolded(over), "***");
      assert.equal(redactor.contains(over), true);
      assert.equal(redactor.containsFolded(over), true);
      // A report can never be fabricated from an input the engine did not scan.
      refused("input_limit_exceeded", () => redactor.findSpans(over));
      refused("input_limit_exceeded", () => redactor.scrubReport(over));
      refused("input_limit_exceeded", () => redactor.findSpansFolded(over));
      refused("input_limit_exceeded", () => redactor.matchedLabels(over));
      refused("input_limit_exceeded", () => redactor.matchedLabelsFolded(over));

      // The policy answers limit overflows only: an incoherent option still
      // reports itself, and it wins over the overflow.
      refused("invalid_mode", () => redactor.scrubFolded(over, "nope"));
      refused("invalid_argument", () => redactor.scrubFolded(over, "minimal", undefined, true));
      refused("invalid_mode", () => redactor.containsFolded(over, "nope"));
      refused("invalid_argument", () => redactor.containsFolded(over, "minimal", undefined, true));
      refused("invalid_mode", () => redactor.findSpansFolded(over, { mode: "nope" }));
      refused("invalid_argument", () => redactor.findSpansFolded(over, { maxChars: -1 }));
      refused("invalid_argument", () => redactor.findSpansFolded(over, { resolveOverlaps: null }));
      refused("invalid_mode", () => redactor.matchedLabelsFolded(over, { mode: "nope" }));
      refused("invalid_argument", () => redactor.matchedLabelsFolded(over, { maxChars: -1 }));
      refused("invalid_argument", () =>
        redactor.matchedLabelsFolded(over, { mode: "minimal", foldFullstop: true }),
      );

      // The no-text validator keeps the fold's exact order: maxChars shape,
      // then foldFullstop shape, then the mode name and mode combination.
      const badMax = refused("invalid_argument", () =>
        redactor.findSpansFolded(over, { mode: "nope", maxChars: -1, foldFullstop: null }),
      );
      assert.match(badMax.message, /max_chars/);
      const badFullstop = refused("invalid_argument", () =>
        redactor.findSpansFolded(over, { mode: "nope", foldFullstop: null }),
      );
      assert.match(badFullstop.message, /fold_fullstop/);
    },
  );

  for (const overflowReplacement of ["[too long]", ""]) {
    withHandle(
      CompiledRedactor.fromRules(rules, {
        maxInputChars: 4,
        onLimitExceeded: "redact",
        overflowReplacement,
      }),
      (redactor) => {
        assert.equal(redactor.scrub("sk-abc12345"), overflowReplacement);
      },
    );
  }

  // A folded character cap and the span budget fail closed the same way:
  // scrubbing answers the replacement, containment answers true, and reports throw.
  withHandle(
    CompiledRedactor.fromRules(rules, { maxSpans: 1, onLimitExceeded: "redact" }),
    (redactor) => {
      const two = "sk-abc12345 sk-def67890";
      assert.equal(redactor.scrub(two), "***");
      assert.equal(redactor.scrubFolded("abc", "ascii_printable", 2), "***");
      assert.equal(redactor.containsFolded("abc", "ascii_printable", 2), true);
      refused("span_limit_exceeded", () => redactor.findSpans(two));
      refused("span_limit_exceeded", () => redactor.scrubReport(two));
      refused("span_limit_exceeded", () => redactor.findSpansFolded(two));
      // No span is materialized, so the span budget never bounds a label set.
      assert.deepEqual(redactor.matchedLabels(two), ["sk"]);
      refused("char_limit_exceeded", () =>
        redactor.findSpansFolded("abc", { maxChars: 2 }),
      );
      refused("char_limit_exceeded", () =>
        redactor.matchedLabelsFolded("abc", { mode: "ascii_printable", maxChars: 2 }),
      );
    },
  );

  withHandle(
    CompiledRedactor.fromRules(rules, { maxInputChars: 4, onLimitExceeded: "throw" }),
    (redactor) => {
      refused("input_limit_exceeded", () => redactor.scrub("sk-abc12345"));
      refused("input_limit_exceeded", () => redactor.contains("sk-abc12345"));
    },
  );
});

test("input limits preserve argument and disposal error precedence", () => {
  withHandle(
    CompiledRedactor.fromRules([], { maxInputChars: 0, onLimitExceeded: "redact" }),
    (redactor) => {
      // A wrong text type is an argument error, never an overflow answer, and
      // it wins over an invalid option just as it does without a compiled cap.
      for (const call of [
        () => redactor.scrub(null),
        () => redactor.scrubReport(null),
        () => redactor.findSpans(null, null),
        () => redactor.contains(null),
        () => redactor.matchedLabels(null),
        () => redactor.matchedLabelsFolded(null),
        () => redactor.scrubFolded(null),
        () => redactor.containsFolded(null),
        () => redactor.findSpansFolded(null, { resolveOverlaps: null }),
      ]) {
        refused("invalid_argument", call);
      }
      refused("invalid_argument", () => redactor.findSpans("x", null));
      refused("invalid_argument", () => redactor.findSpansFolded("x", { resolveOverlaps: null }));

      redactor.free();
      // Disposal is checked first even when the text would overflow and the
      // policy would otherwise answer fail-closed.
      for (const call of [
        () => redactor.scrub("x"),
        () => redactor.scrubReport("x"),
        () => redactor.findSpans("x"),
        () => redactor.contains("x"),
        () => redactor.matchedLabels("x"),
        () => redactor.matchedLabelsFolded("x"),
        () => redactor.scrubFolded("x"),
        () => redactor.containsFolded("x"),
        () => redactor.findSpansFolded("x"),
      ]) {
        refused("handle_disposed", call);
      }
    },
  );
});

test("a portable spec round-trips the limits and the overflow policy", () => {
  const spec = JSON.stringify({
    rules: [{ kind: "prefix", name: "sk", prefixes: ["sk-"], min_tail: 4 }],
    max_input_chars: 4,
    on_limit_exceeded: "redact",
    overflow_replacement: "[too long]",
  });
  withHandle(CompiledRedactor.fromJson(spec), (redactor) => {
    const over = "sk-abc12345";
    assert.equal(redactor.scrub(over), "[too long]");
    assert.equal(redactor.scrubFolded(over), "[too long]");
    assert.equal(redactor.contains(over), true);
    assert.equal(redactor.containsFolded(over), true);
    refused("input_limit_exceeded", () => redactor.scrubReport(over));
    refused("input_limit_exceeded", () => redactor.findSpans(over));
    refused("input_limit_exceeded", () => redactor.findSpansFolded(over));
    assert.equal(redactor.scrub("abcd"), "abcd", "within the cap the scan runs");
  });
});

test("the portable limits spec's observations hold on this surface", () => {
  const portable = JSON.parse(readFileSync(PORTABLE_SPEC, "utf8"));
  withHandle(CompiledRedactor.fromJson(JSON.stringify(portable.spec)), (redactor) => {
    const { fold_mode: mode } = portable;
    for (const observation of portable.within_cap) {
      const { name, text } = observation;
      assert.equal(redactor.scrub(text), observation.scrub, name);
      assert.equal(redactor.scrubFolded(text, mode), observation.scrub_folded, name);
      assert.equal(redactor.contains(text), observation.contains, name);
      assert.equal(redactor.containsFolded(text, mode), observation.contains_folded, name);
      assert.deepEqual(redactor.findSpans(text), observation.spans, name);
      assert.deepEqual(redactor.findSpansFolded(text, { mode }), observation.folded_spans, name);
      const report = redactor.scrubReport(text);
      assert.equal(report.text, observation.scrub, name);
      assert.deepEqual(report.spans, observation.spans, name);
      assert.deepEqual(redactor.matchedLabels(text), observation.labels, name);
      assert.deepEqual(
        redactor.matchedLabelsFolded(text, { mode }),
        observation.labels_folded,
        name,
      );
    }

    // A limit overflow is the compiled policy's answer for scrubs and the fire
    // predicate, and an unconditional refusal for every report.
    const replacement = portable.spec.overflow_replacement;
    for (const { name, text } of portable.over_cap) {
      assert.equal(redactor.scrub(text), replacement, name);
      assert.equal(redactor.scrubFolded(text, mode), replacement, name);
      assert.equal(redactor.contains(text), true, name);
      assert.equal(redactor.containsFolded(text, mode), true, name);
      refused("input_limit_exceeded", () => redactor.findSpans(text));
      refused("input_limit_exceeded", () => redactor.scrubReport(text));
      refused("input_limit_exceeded", () => redactor.findSpansFolded(text, { mode }));
      refused("input_limit_exceeded", () => redactor.matchedLabels(text));
      refused("input_limit_exceeded", () => redactor.matchedLabelsFolded(text, { mode }));
    }
  });
});

test("the limit options are validated fail-closed at compile time", () => {
  for (const options of [
    { onLimitExceeded: "bogus" },
    { overflowReplacement: "***" },
    { onLimitExceeded: "throw", overflowReplacement: "***" },
    { maxInputChars: -1 },
    { maxInputChars: 1.5 },
    { maxInputChars: 2 ** 32 },
  ]) {
    refused("invalid_spec", () => CompiledRedactor.fromRules([], options));
  }
  for (const options of [
    { onLimitExceeded: "\ud800" },
    { onLimitExceeded: "redact", overflowReplacement: "\udc00" },
  ]) {
    refused("argument_not_utf8", () => CompiledRedactor.fromRules([], options));
  }

  refused("invalid_spec", () =>
    CompiledRedactor.fromJson(JSON.stringify({ rules: [], on_limit_exceeded: "bogus" })),
  );
  refused("invalid_spec", () =>
    CompiledRedactor.fromJson(JSON.stringify({ rules: [], overflow_replacement: "***" })),
  );
  refused("argument_not_utf8", () =>
    CompiledRedactor.fromJson(
      '{"rules": [], "on_limit_exceeded": "redact", "overflow_replacement": "\ud800"}',
    ),
  );
  // The escaped spelling is well-formed JSON text, so the document reaches the
  // engine, whose own decoder refuses the unpaired escape.
  refused("invalid_json", () =>
    CompiledRedactor.fromJson(
      JSON.stringify({ rules: [], on_limit_exceeded: "redact", overflow_replacement: "\ud800" }),
    ),
  );
});

test("portable spec integers share the u32::MAX parser ceiling across fields", () => {
  const ceiling = 2 ** 32 - 1;
  const over = ceiling + 1;
  const prefix = (value) => ({
    kind: "prefix",
    name: "x",
    prefixes: ["sk-"],
    min_tail: 1,
    max_tail: value,
  });
  const runMin = (value) => ({
    kind: "segment",
    name: "x",
    segments: [{ kind: "run", charset: "digits", min: value }],
  });
  const delimitedMaxPartLen = (value) => ({
    kind: "segment",
    name: "x",
    segments: [
      {
        kind: "delimited",
        delim: "/",
        charset: "digits",
        min_part_len: 1,
        max_part_len: value,
      },
    ],
  });

  for (const rule of [prefix(ceiling), runMin(ceiling), delimitedMaxPartLen(ceiling)]) {
    withHandle(CompiledRedactor.fromJson(JSON.stringify({ rules: [rule] })), (redactor) => {
      assert.equal(redactor.scrub("unchanged"), "unchanged");
    });
  }
  for (const [field, rule] of [
    ["max_tail", prefix(over)],
    ["min", runMin(over)],
    ["max_part_len", delimitedMaxPartLen(over)],
  ]) {
    const error = refused("invalid_spec", () =>
      CompiledRedactor.fromJson(JSON.stringify({ rules: [rule] })),
    );
    assert.ok(
      error.message.includes(`${field} must be an integer in 0..=${ceiling}`),
      error.message,
    );
  }

  withHandle(
    CompiledRedactor.fromJson(
      JSON.stringify({ rules: [], max_spans: ceiling, max_input_chars: ceiling }),
    ),
    (redactor) => {
      assert.equal(redactor.scrub("ok"), "ok");
    },
  );
  for (const spec of [
    { rules: [], max_spans: over },
    { rules: [], max_input_chars: over },
  ]) {
    refused("invalid_spec", () => CompiledRedactor.fromJson(JSON.stringify(spec)));
  }

  const narrow = [
    [
      "max_sep_bytes",
      (value) => ({
        kind: "context",
        name: "x",
        phrases: ["id"],
        value_segments: [{ kind: "run", charset: "digits", min: 1 }],
        max_sep_bytes: value,
      }),
      "max_sep_bytes must be in 1..=32",
    ],
    [
      "max",
      (value) => ({
        kind: "segment",
        name: "x",
        segments: [
          {
            kind: "repeat",
            item: { kind: "literal", value: "a" },
            min: 1,
            max: value,
          },
        ],
      }),
      "repeat max must be in 1..=16",
    ],
    [
      "min",
      (value) => ({
        kind: "segment",
        name: "x",
        segments: [
          {
            kind: "repeat",
            item: { kind: "literal", value: "a" },
            min: value,
            max: 1,
          },
        ],
      }),
      "repeat min must be <= max",
    ],
  ];
  for (const [field, build, semantic] of narrow) {
    const semanticError = refused("invalid_spec", () =>
      CompiledRedactor.fromJson(JSON.stringify({ rules: [build(ceiling)] })),
    );
    assert.ok(semanticError.message.includes(semantic), semanticError.message);
    const parserError = refused("invalid_spec", () =>
      CompiledRedactor.fromJson(JSON.stringify({ rules: [build(over)] })),
    );
    assert.ok(
      parserError.message.includes(`${field} must be an integer in 0..=${ceiling}`),
      parserError.message,
    );
  }

  const rounds = refused("invalid_spec", () =>
    CompiledRedactor.fromJson(JSON.stringify({ rules: [], max_rounds: ceiling })),
  );
  assert.ok(rounds.message.includes("max_rounds must be in 1..=32"), rounds.message);
  const roundsOver = refused("invalid_spec", () =>
    CompiledRedactor.fromJson(JSON.stringify({ rules: [], max_rounds: over })),
  );
  assert.ok(
    roundsOver.message.includes(`max_rounds must be an integer in 0..=${ceiling}`),
    roundsOver.message,
  );
});

test("findSpansFolded reports exact UTF-16 spans in both overlap modes", () => {
  const rules = [
    {
      kind: "segment",
      name: "abc",
      segments: [{ kind: "literal", value: "abcdefghij" }],
      left_boundary: "none",
      right_boundary: "none",
    },
    {
      kind: "segment",
      name: "bcd",
      segments: [{ kind: "literal", value: "fghijklmno" }],
      left_boundary: "none",
      right_boundary: "none",
    },
  ];
  withHandle(CompiledRedactor.fromRules(rules), (redactor) => {
    // The astral prefix is two UTF-16 code units but one scalar: the report is
    // the caller's coordinate space in both modes.
    const text = "🔐abcdefghijklmno";
    assert.deepEqual(
      redactor.findSpansFolded(text, { mode: "nfkc_invisible" }).map(spanRange),
      redactor.findSpans(text).map(spanRange),
    );
    assert.deepEqual(
      redactor
        .findSpansFolded(text, { mode: "nfkc_invisible", resolveOverlaps: false })
        .map(spanRange),
      redactor.findSpans(text, false).map(spanRange),
    );
  });

  // The default mode folds a hiding zero-width space away and reports the
  // original text the splice replaces.
  withHandle(
    CompiledRedactor.fromRules([
      Rule.prefix("sk", ["sk-"], { minTail: 4, tailCharset: "token_dot" }),
    ]),
    (redactor) => {
      const split = "sk-\u200Babc12345";
      assert.deepEqual(redactor.findSpansFolded(split, { mode: "minimal" }).map(spanRange), [
        [0, 12, "sk"],
      ]);
      assert.equal(redactor.scrubFolded(split, "minimal"), "***");

      // `ascii_printable` is the default mode, and it drops the zero-width
      // space too, so the default report is that mode's.
      assert.deepEqual(
        redactor.findSpansFolded(split).map(spanRange),
        redactor.findSpansFolded(split, { mode: "ascii_printable" }).map(spanRange),
      );
      assert.deepEqual(redactor.findSpansFolded(split, null), redactor.findSpansFolded(split));

      // A valid foldFullstop value reaches the new report method: NFKC's
      // default reveals this token, while opting out leaves U+3002 intact.
      const fullstop = "sk-ab。c12345";
      assert.deepEqual(
        redactor.findSpansFolded(fullstop, { mode: "nfkc_invisible" }).map(spanRange),
        [[0, 12, "sk"]],
      );
      assert.deepEqual(
        redactor
          .findSpansFolded(fullstop, { mode: "nfkc_invisible", foldFullstop: false })
          .map(spanRange),
        [],
      );
    },
  );

  // A lone surrogate is masked and folds as non-printable, exactly as it does
  // in `scrubFolded`; both report modes still index the caller's string after
  // an astral prefix, including the unresolved non-identity fold lane.
  withHandle(
    CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]),
    (redactor) => {
      const split = "🔐sk-\ud800abc12345";
      for (const resolveOverlaps of [true, false]) {
        assert.deepEqual(
          redactor.findSpansFolded(split, { mode: "renderless", resolveOverlaps }).map(spanRange),
          [[2, 14, "sk"]],
        );
      }
      assert.equal(redactor.scrubFolded(split, "renderless"), "🔐***");
    },
  );
});

test("findSpansFolded validates its fold options and character cap", () => {
  withHandle(
    CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]),
    (redactor) => {
      refused("char_limit_exceeded", () =>
        redactor.findSpansFolded("a\u200Bb", { mode: "minimal", maxChars: 1 }),
      );
      refused("invalid_mode", () => redactor.findSpansFolded("x", { mode: "nope" }));
      refused("invalid_argument", () =>
        redactor.findSpansFolded("x", { mode: "minimal", foldFullstop: true }),
      );
      refused("invalid_argument", () => redactor.findSpansFolded("x", { maxChars: Number.NaN }));
      for (const resolveOverlaps of [null, "yes", 1]) {
        refused("invalid_argument", () =>
          redactor.findSpansFolded("x", { resolveOverlaps }),
        );
      }
      refused("argument_not_utf8", () => redactor.findSpansFolded("x", { mode: "\ud800" }));
      // Argument shape is checked before the scan: a non-string text, a
      // non-object options bag, and a non-boolean overlap flag each refuse.
      refused("invalid_argument", () => redactor.findSpansFolded(null));
      refused("invalid_argument", () => redactor.findSpansFolded("x", "options"));
      refused("invalid_argument", () => redactor.findSpans("x", null));
    },
  );
});

test("fromRules refuses non-finite numeric fields instead of applying defaults", () => {
  // JSON.stringify writes NaN and infinities as null. In this schema null means
  // "absent", so serialization must not turn a bad limit into an unbounded scan or
  // a bad rule bound into the engine's default before validation can see it.
  for (const value of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    refused("invalid_spec", () => CompiledRedactor.fromRules([], { maxSpans: value }));
    refused("invalid_spec", () => CompiledRedactor.fromRules([], { maxInputChars: value }));
    refused("invalid_spec", () =>
      CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: value })]),
    );
  }
});

test("compiled specs refuse values that JSON would omit or cannot encode", () => {
  // An invalid value must not silently become a default merely because JSON.stringify
  // omits symbol- and function-valued object properties, wherever it sits in the spec.
  // BigInt has no JSON spelling and must be a spec refusal, not a serialization error.
  for (const options of [
    { maxInputChars: Symbol("cap") },
    { maxInputChars: () => 1 },
    { maxSpans: Symbol("cap") },
    { maxSpans: () => 1 },
    { defaultReplace: Symbol("replace") },
  ]) {
    refused("invalid_spec", () => CompiledRedactor.fromRules([], options));
  }
  refused("invalid_spec", () =>
    CompiledRedactor.fromRules([
      { kind: "prefix", name: "sk", prefixes: ["sk-"], min_tail: () => 4 },
    ]),
  );
  for (const options of [
    { caseInsensitive: Symbol("flag") },
    { matchMode: () => "exact" },
    { matchMode: 1n },
    { separators: Symbol("separators") },
    { separators: 1n },
    { exactKeys: Symbol("keys") },
    { caseFold: Symbol("fold") },
  ]) {
    refused("invalid_spec", () => CompiledKeyMatcher.fromKeys(["token"], options));
  }
});

test("a spec is validated fail-closed before any text is scanned", () => {
  refused("invalid_json", () => CompiledRedactor.fromJson("not json"));
  refused("invalid_spec", () =>
    CompiledRedactor.fromJson(
      JSON.stringify({ rules: [{ kind: "prefix", name: "p", prefixes: ["sk-"], min_typo: 4 }] }),
    ),
  );
  refused("invalid_rule", () =>
    CompiledRedactor.fromJson(JSON.stringify({ rules: [{ kind: "mask", name: "p" }] })),
  );
  // The engine compiles a built-in rule set itself, so a validator on one is refused;
  // the spec type does not offer the field for that reason.
  refused("invalid_spec", () =>
    CompiledRedactor.fromJson(
      JSON.stringify({
        rules: [{ kind: "builtin", name: "jwt", builtin: "log:jwt_tokens", validator: "luhn" }],
      }),
    ),
  );
  refused("invalid_spec", () =>
    CompiledKeyMatcher.fromJson(JSON.stringify({ keys: ["token"], matchmode: "exact" })),
  );
});

test("fromRules and fromKeys refuse unknown option keys fail-closed", () => {
  for (const options of [
    { maxInputChar: 5, onLimitExceeded: "redact" },
    { max_input_chars: 5 },
    { maxRound: 2 },
    { extra: true },
    { toString: "x" },
  ]) {
    refused("invalid_spec", () => CompiledRedactor.fromRules([], options));
  }
  withHandle(CompiledRedactor.fromRules([], null), (redactor) => {
    assert.equal(redactor.scrub("ok"), "ok");
  });

  for (const options of [
    { maxInputChar: 5, onLimitExceeded: "match" },
    { max_input_chars: 5 },
    { extra: true },
    { toString: "x" },
  ]) {
    refused("invalid_spec", () => CompiledKeyMatcher.fromKeys(["token"], options));
  }
  withHandle(CompiledKeyMatcher.fromKeys(["token"], null), (matcher) => {
    assert.equal(matcher.isSensitive("x.token"), true);
  });
});

test("builders and folded scan methods refuse unknown option keys fail-closed", () => {
  for (const build of [
    () => Seg.literal("a", { caseinsensitiv: true }),
    () => Seg.run("digits", { maxLen: 4 }),
    () => Seg.digits(4, 4, { captured: true }),
    () => Seg.delimited(".", "digits", { min_parts: 2 }),
    () => Seg.repeat(Seg.literal("a"), { min: 1, max: 3, separator: "-" }),
    () => Rule.builtin("b", "log:jwt_tokens", { validator: "luhn" }),
    () => Rule.prefix("p", ["sk-"], { min_tail: 8 }),
    () => Rule.segment("s", [Seg.digits(4)], { left_boundary: "word" }),
    () => Rule.context("c", ["dob"], [Seg.digits(4)], { redact_target: "full" }),
    () => Rule.literals("l", ["secret"], { caseinsensitiv: true }),
    () => Rule.kv("k", ["api_key"], { separatorEquivalance: true, casefold: "unicode" }),
    () => Rule.url("u", { allowHostsList: [] }),
    () => Rule.url("u", { validator: "luhn" }),
  ]) {
    refused("invalid_spec", build);
  }

  withHandle(CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]), (redactor) => {
    for (const options of [
      { maxchars: 8 },
      { resolveOverlaps: false },
      { extra: true },
      { toString: "x" },
    ]) {
      refused("invalid_argument", () => redactor.matchedLabelsFolded("sk-1234", options));
    }
    for (const options of [
      { maxchars: 8 },
      { resolveOverlap: false },
      { extra: true },
      { toString: "x" },
    ]) {
      refused("invalid_argument", () => redactor.findSpansFolded("sk-1234", options));
    }
  });
});

test("compiled-handle text arguments are total, while spec and mode arguments stay strict", () => {
  withHandle(CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]), (redactor) =>
    withHandle(CompiledKeyMatcher.fromKeys(["token"]), (matcher) => {
      // Text is total: each lone surrogate crosses as one U+FFFD, so the 1:1
      // neutralization is the answer where no rule fires.
      for (const call of [
        () => redactor.scrub("\ud800"),
        () => redactor.scrubReport("ok \udc00"),
        () => redactor.findSpans("\ud800"),
        () => redactor.contains("\ud800"),
        () => redactor.matchedLabels("\ud800"),
        () => redactor.matchedLabelsFolded("\ud800"),
        () => redactor.scrubFolded("\ud800"),
        () => redactor.containsFolded("\ud800"),
        () => redactor.findSpansFolded("\ud800"),
        () => matcher.isSensitive("\ud800"),
        () => matcher.matchingKey("ok \udc00"),
      ]) {
        assert.doesNotThrow(call);
      }
      assert.equal(redactor.scrub("a\ud800b"), "a\ufffdb");
      assert.equal(redactor.scrubFolded("a\ud800b"), "a\ufffdb");

      // Config stays strict: a mode name is not scanned as text.
      refused("argument_not_utf8", () => redactor.scrubFolded("ok", "\ud800"));
      refused("argument_not_utf8", () => redactor.containsFolded("ok", "\udc00"));
      refused("argument_not_utf8", () =>
        CompiledRedactor.fromRules([], { salt: "\ud800" }),
      );
      refused("argument_not_utf8", () =>
        CompiledRedactor.fromJson('{"rules": [], "salt": "\ud800"}'),
      );

      // A builder spec value is serialized as JSON, so a lone surrogate crosses as an
      // escape the engine cannot decode: refused as undecodable JSON, never silently
      // replaced with U+FFFD and never scanned as different text.
      refused("invalid_json", () =>
        CompiledRedactor.fromRules([Rule.prefix("p", ["\ud800"], { minTail: 4 })]),
      );
    }),
  );
});

test("a secret split by a lone surrogate is revealed by the folded scan", () => {
  // The raw scan cannot span the replacement the boundary substituted, so `contains`
  // and `scrub` miss it. The renderless folds drop it as the non-printable it was.
  withHandle(CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]), (redactor) => {
    for (const unit of ["\ud800", "\udc00", "\udc00\ud800"]) {
      const text = `sk-${unit}abc12345`;
      const substituted = `sk-${REPLACEMENT.repeat(unit.length)}abc12345`;
      assert.equal(redactor.contains(text), false, JSON.stringify(unit));
      assert.equal(redactor.scrub(text), substituted);
      for (const mode of ["renderless", "nfkc_renderless", "ascii_printable"]) {
        assert.equal(redactor.containsFolded(text, mode), true, `${JSON.stringify(unit)} in ${mode}`);
        assert.equal(redactor.scrubFolded(text, mode), "***", `${JSON.stringify(unit)} in ${mode}`);
      }
      // A mode that keeps the replacement keeps the split, exactly as a literal
      // U+FFFD would: only the neutralized original is masked. (The output is the
      // boundary's 1:1 neutralization, never the caller's lone surrogate.)
      assert.equal(redactor.containsFolded(text, "minimal"), false, JSON.stringify(unit));
      assert.equal(redactor.scrubFolded(text, "minimal"), substituted);
    }

    // Table-only `renderless` keeps a caller's literal U+FFFD printable;
    // `nfkc_renderless` drops literal U+FFFD as part of its evasion fold while
    // leaving unrelated text carrying U+FFFD untouched.
    const literal = "sk-\ufffdabc12345";
    assert.equal(redactor.containsFolded(literal, "renderless"), false);
    assert.equal(redactor.scrubFolded(literal, "renderless"), literal);
    assert.equal(redactor.containsFolded(literal, "nfkc_renderless"), true);
    assert.equal(redactor.scrubFolded(literal, "nfkc_renderless"), "***");
    assert.equal(redactor.scrubFolded(`caf\ufffd ${literal}`, "nfkc_renderless"), "caf\ufffd ***");
    assert.equal(redactor.containsFolded("caf\ufffd", "nfkc_renderless"), false);
    assert.equal(redactor.scrubFolded("caf\ufffd", "nfkc_renderless"), "caf\ufffd");
  });
});

test("compiled report spans index the caller's string after lone surrogates", () => {
  withHandle(CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]), (redactor) => {
    // `🔐` is one scalar in two code units, so the lone surrogate after it exercises
    // the scalar-index mask and the UTF-16 span conversion at once.
    const text = `🔐\ud800 sk-abc12345`;
    const report = redactor.scrubReport(text);
    assert.equal(report.text, `🔐\ufffd ***`);
    const [span] = report.spans;
    assert.deepEqual([span.start, span.end], [4, 15]);
    assert.equal(text.slice(span.start, span.end), "sk-abc12345");
    assert.deepEqual(redactor.findSpans(text), report.spans);
    assert.equal(redactor.contains(text), true);
  });

  withHandle(CompiledKeyMatcher.fromKeys(["token"]), (matcher) => {
    // A neutralized surrogate is never a separator, so it cannot close the segment…
    assert.equal(matcher.isSensitive(`\ud800.token`), true);
    assert.equal(matcher.matchingKey(`\ud800.token`), "token");
    // …and the key query is total in both directions.
    assert.equal(matcher.isSensitive(`token\ud800`), false);
    assert.equal(matcher.matchingKey(`\udc00\ud800`), undefined);
  });

  withHandle(
    CompiledKeyMatcher.fromKeys(["api_key"], { splitCamelCase: true, separatorEquivalence: true }),
    (composed) => {
      // With both segmentations on, a neutralized surrogate is no boundary either:
      // it cannot open or close the camelCase-derived segments, and a real
      // separator beside them still can.
      assert.equal(composed.matchingKey(`\ud800.apiKey`), "api_key");
      assert.equal(composed.matchingKey(`x\ud800.apiKey`), "api_key");
      assert.equal(composed.isSensitive(`\ud800apiKey`), false);
      assert.equal(composed.isSensitive(`apiKey\ud800`), false);
      assert.equal(composed.matchingKey(`\udc00\ud800`), undefined);
    },
  );
});

// --- the key matcher ------------------------------------------------------

test("the key matcher matches separator-delimited telemetry segments", () => {
  withHandle(
    CompiledKeyMatcher.fromKeys(TELEMETRY_KEYS, {
      matchMode: "segment",
      separators: "._-",
    }),
    (matcher) => {
      for (const key of [
        "http.request.header.authorization",
        "http.request.header.cookie",
        "gen_ai.session.id",
        "user.email",
        "x.api-key.v1",
        "x.api_key",
        "x.api.key.v1",
        "messaging.batch.token",
      ]) {
        assert.equal(matcher.isSensitive(key), true, key);
      }
      // A longer word that merely starts with a configured entry is not that entry.
      assert.equal(matcher.isSensitive("tokenizer.version"), false);
      assert.equal(matcher.matchingKey("tokenizer.version"), undefined);
      assert.equal(matcher.isSensitive("x.api"), false);

      assert.equal(matcher.matchingKey("http.request.header.authorization"), "authorization");
      assert.equal(matcher.matchingKey("x.api-key.v1"), "api-key");
      assert.equal(matcher.matchingKey("x.api.key.v1"), "api.key");
      assert.equal(matcher.matchingKey("x.api_key"), "api_key");
    },
  );
});

test("the key matcher honours exact, substring and case sensitivity", () => {
  withHandle(CompiledKeyMatcher.fromKeys(["token"], { matchMode: "exact" }), (exact) => {
    assert.equal(exact.isSensitive("token"), true);
    assert.equal(exact.isSensitive("TOKEN"), true);
    assert.equal(exact.isSensitive("x.token"), false);
  });

  withHandle(CompiledKeyMatcher.fromKeys(["token"], { matchMode: "substring" }), (substring) => {
    assert.equal(substring.isSensitive("tokenizer"), true);
    assert.equal(substring.matchingKey("my-token-here"), "token");
  });

  withHandle(
    CompiledKeyMatcher.fromKeys(["token"], { matchMode: "exact", caseInsensitive: false }),
    (sensitive) => {
      assert.equal(sensitive.isSensitive("TOKEN"), false);
    },
  );
  for (const caseInsensitive of [() => false, 1n]) {
    refused("invalid_spec", () => CompiledKeyMatcher.fromKeys(["token"], { caseInsensitive }));
  }

  withHandle(CompiledKeyMatcher.fromKeys(["secret"], { separators: "/" }), (custom) => {
    assert.equal(custom.isSensitive("config/secret"), true);
    assert.equal(custom.isSensitive("config.secret"), false);
  });

  withHandle(
    CompiledKeyMatcher.fromKeys(["token"], {
      matchMode: "substring",
      exactKeys: ["authorization"],
    }),
    (withExact) => {
      assert.equal(withExact.matchingKey("authorization"), "authorization");
      assert.equal(withExact.isSensitive("tokenizer"), true);
    },
  );
});

test("the key matcher folds case over Unicode simple folding when asked", () => {
  // The ASCII default folds `A-Z` only, so a non-ASCII case partner misses.
  withHandle(CompiledKeyMatcher.fromKeys(["passwd"]), (ascii) => {
    assert.equal(ascii.isSensitive("x.paſswd"), false);
    assert.equal(ascii.matchingKey("x.PASSWD"), "passwd");
  });
  withHandle(CompiledKeyMatcher.fromKeys(["passwd"], { caseFold: "ascii" }), (explicit) => {
    assert.equal(explicit.isSensitive("x.paſswd"), false);
  });
  // An omitted option takes that same default; only an explicit value changes it.
  withHandle(CompiledKeyMatcher.fromKeys(["passwd"], { caseFold: undefined }), (omitted) => {
    assert.equal(omitted.isSensitive("x.paſswd"), false);
    assert.equal(omitted.matchingKey("x.PASSWD"), "passwd");
  });

  // `ſ`/`s`, `K`/`k`, `İ`/`i`, `ı`/`i`, and non-ASCII scripts all fold, in every mode.
  withHandle(CompiledKeyMatcher.fromKeys(["passwd"], { caseFold: "unicode" }), (unicode) => {
    for (const key of ["x.passwd", "x.paſswd", "PAſSWD"]) {
      assert.equal(unicode.matchingKey(key), "passwd", key);
    }
  });
  withHandle(CompiledKeyMatcher.fromKeys(["api_key"], { caseFold: "unicode" }), (kelvin) => {
    assert.equal(kelvin.matchingKey("api_Key"), "api_key");
    assert.equal(kelvin.matchingKey("APı_KEY"), "api_key");
  });
  withHandle(
    CompiledKeyMatcher.fromKeys(["admİn"], { matchMode: "exact", caseFold: "unicode" }),
    (dotted) => {
      assert.equal(dotted.matchingKey("ADMİN"), "admİn");
      assert.equal(dotted.isSensitive("x.admİn"), false);
    },
  );
  withHandle(
    CompiledKeyMatcher.fromKeys(["KEY"], { matchMode: "substring", caseFold: "unicode" }),
    (substring) => {
      assert.equal(substring.matchingKey("monkey"), "KEY");
    },
  );
  withHandle(
    CompiledKeyMatcher.fromKeys(["κωδικος"], { caseFold: "unicode" }),
    (greek) => {
      // Final sigma folds onto sigma, so either spelling of the key matches.
      assert.equal(greek.matchingKey("ΚΩΔΙΚΟΣ"), "κωδικος");
    },
  );
  withHandle(
    CompiledKeyMatcher.fromKeys([], { exactKeys: ["İD"], caseFold: "unicode" }),
    (exactKeys) => {
      assert.equal(exactKeys.matchingKey("ID"), "İD");
      assert.equal(exactKeys.isSensitive("x.ID"), false);
    },
  );

  // Simple folding only: no `ß`->`ss`, no `ﬁ`->`fi`; `ẞ` folds to `ß`.
  withHandle(CompiledKeyMatcher.fromKeys(["ss"], { caseFold: "unicode" }), (sharpS) => {
    assert.equal(sharpS.isSensitive("ß"), false);
    assert.equal(sharpS.isSensitive("ẞ"), false);
  });
  withHandle(CompiledKeyMatcher.fromKeys(["ß"], { caseFold: "unicode" }), (registered) => {
    assert.equal(registered.matchingKey("ẞ"), "ß");
  });
  withHandle(CompiledKeyMatcher.fromKeys(["fi"], { caseFold: "unicode" }), (ligature) => {
    assert.equal(ligature.isSensitive("ﬁ"), false);
  });

  // The portable document carries the same option.
  withHandle(
    CompiledKeyMatcher.fromJson(JSON.stringify({ keys: ["passwd"], case_fold: "unicode" })),
    (ported) => {
      assert.equal(ported.matchingKey("x.paſswd"), "passwd");
    },
  );
});

test("a case fold the engine cannot apply is refused fail-closed", () => {
  // An unknown name is not one of the two folds; `null` and every non-string are
  // refused before serialization, where JSON would drop or mangle them.
  refused("invalid_rule", () => CompiledKeyMatcher.fromKeys(["token"], { caseFold: "full" }));
  refused("invalid_rule", () =>
    CompiledKeyMatcher.fromJson(JSON.stringify({ keys: ["token"], case_fold: "full" })),
  );
  for (const value of [null, 1, true]) {
    refused("invalid_spec", () =>
      CompiledKeyMatcher.fromJson(JSON.stringify({ keys: ["token"], case_fold: value })),
    );
  }
  for (const caseFold of [null, 1, true, 1n, () => "unicode", Symbol("unicode")]) {
    refused("invalid_spec", () => CompiledKeyMatcher.fromKeys(["token"], { caseFold }));
  }

  // A Unicode fold needs case-insensitive comparison; the explicit ASCII fold is legal.
  refused("invalid_spec", () =>
    CompiledKeyMatcher.fromKeys(["token"], { caseInsensitive: false, caseFold: "unicode" }),
  );
  refused("invalid_spec", () =>
    CompiledKeyMatcher.fromJson(
      JSON.stringify({ keys: ["token"], case_insensitive: false, case_fold: "unicode" }),
    ),
  );
  withHandle(
    CompiledKeyMatcher.fromKeys(["token"], {
      matchMode: "exact",
      caseInsensitive: false,
      caseFold: "ascii",
    }),
    (sensitive) => {
      assert.equal(sensitive.isSensitive("token"), true);
      assert.equal(sensitive.isSensitive("TOKEN"), false);
    },
  );
});

test("the key matcher widens camelCase boundaries when asked", () => {
  // The default leaves the key as one segment, so a camelCase word is not a segment.
  withHandle(CompiledKeyMatcher.fromKeys(["key"]), (literal) => {
    assert.equal(literal.isSensitive("userApiKey"), false);
  });

  withHandle(
    CompiledKeyMatcher.fromKeys(["api", "token", "http"], { splitCamelCase: true }),
    (camel) => {
      assert.equal(camel.matchingKey("userApiKey"), "api");
      assert.equal(camel.matchingKey("v2Token"), "token");
      assert.equal(camel.matchingKey("parseHTTPResponse"), "http");
      // A boundary exists only where a camelCase transition does.
      assert.equal(camel.matchingKey("userapikey"), undefined);
    },
  );

  // Camel boundaries can be the only segmentation: `separators: ""` compiles
  // with `splitCamelCase` on and stays refused without it.
  withHandle(
    CompiledKeyMatcher.fromKeys(["api"], { separators: "", splitCamelCase: true }),
    (camelOnly) => {
      assert.equal(camelOnly.matchingKey("userApiKey"), "api");
      assert.equal(camelOnly.matchingKey("user_api_key"), undefined);
    },
  );
  refused("invalid_spec", () => CompiledKeyMatcher.fromKeys(["api"], { separators: "" }));
});

test("the key matcher folds every separator spelling when asked", () => {
  // The default keeps separator bytes distinct, so `_` never matches `-` or `.`.
  withHandle(CompiledKeyMatcher.fromKeys(["api_key"]), (literal) => {
    assert.equal(literal.isSensitive("x-api-key"), false);
  });

  withHandle(
    CompiledKeyMatcher.fromKeys(["api_key"], { separatorEquivalence: true }),
    (equivalent) => {
      for (const key of ["x_api_key", "x-api-key", "x.api.key", "x-api.key"]) {
        assert.equal(equivalent.matchingKey(key), "api_key", key);
      }
      // A positional fold, never a collapse.
      assert.equal(equivalent.matchingKey("xapikey"), undefined);
      assert.equal(equivalent.matchingKey("x-api--key"), undefined);
      assert.equal(equivalent.matchingKey("x.api"), undefined);
    },
  );

  // The spelling literally present in the key wins the tie, so `matchingKey`
  // names the entry the caller wrote there.
  withHandle(
    CompiledKeyMatcher.fromKeys(["api_key", "api-key"], { separatorEquivalence: true }),
    (bothSpellings) => {
      assert.equal(bothSpellings.matchingKey("x.api-key.v1"), "api-key");
      assert.equal(bothSpellings.matchingKey("x.api_key.v1"), "api_key");
      // Neither spelling is literally present, so the earliest registration wins.
      assert.equal(bothSpellings.matchingKey("x.api.key.v1"), "api_key");
    },
  );
});

test("the key matcher composes camel splitting with separator equivalence", () => {
  withHandle(
    CompiledKeyMatcher.fromKeys(["api_key"], {
      splitCamelCase: true,
      separatorEquivalence: true,
    }),
    (composed) => {
      for (const key of [
        "x_api_key",
        "x-api-key",
        "x.api.key",
        "xApiKey",
        "apiKey",
        "x-apiKey",
      ]) {
        assert.equal(composed.matchingKey(key), "api_key", key);
      }
      assert.equal(composed.matchingKey("x.apikey"), undefined);
    },
  );

  // The camel pass adds candidates; it never discards a first-pass match, so
  // single-word entries keep matching the key as written.
  withHandle(
    CompiledKeyMatcher.fromKeys(["apikey", "oauth"], {
      splitCamelCase: true,
      separatorEquivalence: true,
    }),
    (singleWords) => {
      assert.equal(singleWords.matchingKey("xApiKey"), "apikey");
      assert.equal(singleWords.matchingKey("userOAuth"), "oauth");
    },
  );
});

test("a portable key matcher spec carries both segmentations and fails closed", () => {
  // The JSON keys match Python's keywords 1:1, so one document ports unchanged.
  withHandle(
    CompiledKeyMatcher.fromJson(
      JSON.stringify({
        keys: ["api_key"],
        split_camel_case: true,
        separator_equivalence: true,
      }),
    ),
    (ported) => {
      assert.equal(ported.matchingKey("xApiKey"), "api_key");
      assert.equal(ported.matchingKey("x-api-key"), "api_key");
    },
  );

  // An absent key takes its `false` default; `null` and every non-boolean are
  // refused rather than coerced, from the JS options and the JSON document alike.
  withHandle(
    CompiledKeyMatcher.fromJson(JSON.stringify({ keys: ["api"], split_camel_case: false })),
    (explicit) => {
      assert.equal(explicit.isSensitive("userApiKey"), false);
    },
  );
  withHandle(
    CompiledKeyMatcher.fromKeys(["api_key"], {
      splitCamelCase: undefined,
      separatorEquivalence: undefined,
    }),
    (omitted) => {
      assert.equal(omitted.matchingKey("x_api_key"), "api_key");
      assert.equal(omitted.isSensitive("xApiKey"), false);
      assert.equal(omitted.isSensitive("x-api-key"), false);
    },
  );
  for (const field of ["split_camel_case", "separator_equivalence"]) {
    for (const value of [null, "yes", 1]) {
      refused("invalid_spec", () =>
        CompiledKeyMatcher.fromJson(JSON.stringify({ keys: ["token"], [field]: value })),
      );
    }
  }
  for (const options of [
    { splitCamelCase: null },
    { separatorEquivalence: null },
    { splitCamelCase: "yes" },
    { separatorEquivalence: 1 },
    { splitCamelCase: () => true },
    { separatorEquivalence: 1n },
  ]) {
    refused("invalid_spec", () => CompiledKeyMatcher.fromKeys(["token"], options));
  }

  // `splitCamelCase` widens `segment` matches only; `separatorEquivalence`
  // reaches `exact` mode too, and needs separators to fold every spelling
  // onto.
  for (const options of [
    { matchMode: "exact", splitCamelCase: true },
    { matchMode: "substring", separatorEquivalence: true },
    { separators: "", separatorEquivalence: true },
  ]) {
    refused("invalid_spec", () => CompiledKeyMatcher.fromKeys(["api_key"], options));
  }

  // The documented exact-mode reach: any separator spelling of the whole key,
  // and nothing more than the whole key.
  withHandle(
    CompiledKeyMatcher.fromKeys(["set-cookie", "cookie"], {
      matchMode: "exact",
      separatorEquivalence: true,
    }),
    (exact) => {
      assert.equal(exact.matchingKey("set_cookie"), "set-cookie");
      assert.equal(exact.matchingKey("cookie"), "cookie");
      assert.equal(exact.matchingKey("cookie_banner"), undefined);
      assert.equal(exact.matchingKey("x.set_cookie"), undefined);
    },
  );
});

test("the key matcher agrees with the cross-surface parity matrix", () => {
  for (const { name, spec, queries } of PARITY_MATRIX.matches) {
    withHandle(CompiledKeyMatcher.fromJson(JSON.stringify(spec)), (matcher) => {
      for (const { key, match } of queries) {
        assert.equal(matcher.isSensitive(key), match !== null, `${name}: ${key}`);
        assert.equal(matcher.matchingKey(key) ?? null, match, `${name}: ${key}`);
      }
    });
  }
  for (const { name, spec, queries } of PARITY_MATRIX.limits) {
    withHandle(CompiledKeyMatcher.fromJson(JSON.stringify(spec)), (matcher) => {
      for (const query of queries) {
        assertExpectation(matcher, "matchingKey", query.key, query.matching_key, name);
        assertExpectation(matcher, "isSensitive", query.key, query.is_sensitive, name);
      }
    });
  }
  for (const { name, spec } of PARITY_MATRIX.refusals) {
    try {
      refused("invalid_spec", () => CompiledKeyMatcher.fromJson(JSON.stringify(spec)));
    } catch (error) {
      assert.fail(`${name}: ${error.message}`);
    }
  }
});

test("a compiled key matcher caps its queries and fails closed under match", () => {
  withHandle(CompiledKeyMatcher.fromKeys(["token"], { maxInputChars: 5 }), (throwing) => {
    assert.equal(throwing.isSensitive("token"), true);
    assert.equal(throwing.matchingKey("token"), "token");
    refused("input_limit_exceeded", () => throwing.isSensitive("x.token"));
    refused("input_limit_exceeded", () => throwing.matchingKey("x.token"));

    // The cap counts Unicode scalars: two astral scalars and two lone surrogates
    // each fit a two-scalar cap, where their UTF-16 widths do not.
    withHandle(CompiledKeyMatcher.fromKeys(["token"], { maxInputChars: 2 }), (two) => {
      assert.equal(two.isSensitive("\u{1f389}\u{1f389}"), false);
      assert.equal(two.isSensitive("\ud800\ud800"), false);
      refused("input_limit_exceeded", () => two.isSensitive("ab\u{1f389}"));
      refused("input_limit_exceeded", () => two.isSensitive("\ud800\ud800\ud800"));
    });
  });

  // `"match"` fails closed for the fire predicate only: a key name is never
  // fabricated, so `matchingKey` still refuses under both policies.
  withHandle(
    CompiledKeyMatcher.fromKeys(["token"], { maxInputChars: 5, onLimitExceeded: "match" }),
    (matching) => {
      assert.equal(matching.isSensitive("x.token"), true);
      refused("input_limit_exceeded", () => matching.matchingKey("x.token"));
      assert.equal(matching.isSensitive("\ud800\ud800\ud800\ud800\ud800\ud800"), true);
      refused("input_limit_exceeded", () =>
        matching.matchingKey("\ud800\ud800\ud800\ud800\ud800\ud800"),
      );
      assert.equal(matching.matchingKey("token"), "token");
      assert.equal(matching.isSensitive("nope"), false);
    },
  );
});

test("a portable key matcher spec carries the input cap and its policy", () => {
  withHandle(
    CompiledKeyMatcher.fromJson(
      JSON.stringify({ keys: ["token"], max_input_chars: 3, on_limit_exceeded: "match" }),
    ),
    (ported) => {
      assert.equal(ported.isSensitive("x.token"), true);
      refused("input_limit_exceeded", () => ported.matchingKey("x.token"));
    },
  );

  // `null` is unbounded for both fields; a wrong spelling or type is `invalid_spec`.
  withHandle(
    CompiledKeyMatcher.fromJson(
      JSON.stringify({ keys: ["token"], max_input_chars: null, on_limit_exceeded: null }),
    ),
    (unbounded) => {
      assert.equal(unbounded.isSensitive("x.token"), true);
    },
  );
  withHandle(
    CompiledKeyMatcher.fromKeys(["token"], { maxInputChars: 2 ** 32 - 1 }),
    (largest) => {
      assert.equal(largest.isSensitive("token"), true);
    },
  );
  for (const spec of [
    { keys: ["token"], on_limit_exceeded: "redact" },
    { keys: ["token"], max_input_chars: -1 },
    { keys: ["token"], max_input_chars: 1.5 },
    { keys: ["token"], max_input_chars: 2 ** 32 },
    { keys: ["token"], max_input_chars: "5" },
    { keys: ["token"], on_limit_exceeded: 1 },
  ]) {
    refused("invalid_spec", () => CompiledKeyMatcher.fromJson(JSON.stringify(spec)));
  }
  for (const options of [
    { onLimitExceeded: "redact" },
    { onLimitExceeded: null },
    { maxInputChars: null },
    { maxInputChars: "5" },
    { maxInputChars: () => 5 },
    { maxInputChars: 1n },
    { maxInputChars: 2 ** 32 },
    { maxInputChars: Number.POSITIVE_INFINITY },
  ]) {
    refused("invalid_spec", () => CompiledKeyMatcher.fromKeys(["token"], options));
  }
  refused("argument_not_utf8", () =>
    CompiledKeyMatcher.fromKeys(["token"], { onLimitExceeded: "\ud800" }),
  );
});

test("key matcher limits preserve argument and disposal error precedence", () => {
  withHandle(
    CompiledKeyMatcher.fromKeys(["token"], { maxInputChars: 0, onLimitExceeded: "match" }),
    (matcher) => {
      refused("invalid_argument", () => matcher.isSensitive(null));
      refused("invalid_argument", () => matcher.matchingKey(7));

      matcher.free();
      // Disposal is checked first even where the key would overflow and the policy
      // would otherwise answer fail-closed.
      refused("handle_disposed", () => matcher.isSensitive("x"));
      refused("handle_disposed", () => matcher.matchingKey("x"));
    },
  );
});

/**
 * The shared cross-surface rule matrix: one portable rule sequence per case plus the
 * text it must scrub, the redactor-level options it carries, and, for a combined
 * pipeline, the wider scan expectations (`spans`, `report_counts`, `contains`,
 * `labels`, and the folded set). A case may instead expect a runtime refusal
 * (`runtime_error`, or `report_error` for the methods that can never answer a
 * fail-closed value). Consumed unchanged by the Rust core tests, the Python tests,
 * and the WASM Rust tests.
 */
const RULE_PARITY_MATRIX = JSON.parse(
  readFileSync(
    fileURLToPath(new URL("../../../tests/redactor_rule_parity.json", import.meta.url)),
    "utf8",
  ),
);

function ruleParityCase(name) {
  const entry = RULE_PARITY_MATRIX.cases.find((candidate) => candidate.name === name);
  if (!entry) {
    throw new Error(`unknown parity case ${name}`);
  }
  return entry;
}

function ruleParityRules(name) {
  return ruleParityCase(name).rules;
}

/** The portable spec key to this package's option spelling. */
const PARITY_OPTION_FIELDS = {
  max_rounds: "maxRounds",
  max_spans: "maxSpans",
  max_input_chars: "maxInputChars",
  on_limit_exceeded: "onLimitExceeded",
  overflow_replacement: "overflowReplacement",
  default_replace: "defaultReplace",
};

/** The redactor-level options a parity case carries, in this package's names. */
function parityOptions(entry) {
  const options = {};
  for (const [spec, option] of Object.entries(PARITY_OPTION_FIELDS)) {
    if (spec in entry) {
      options[option] = entry[spec];
    }
  }
  return options;
}

function parityCompile(entry) {
  const options = parityOptions(entry);
  return Object.keys(options).length === 0
    ? CompiledRedactor.fromRules(entry.rules)
    : CompiledRedactor.fromRules(entry.rules, options);
}

/** The fixture's canonical scalar-coordinate spans in this package's UTF-16 space. */
function expectedUtf16Spans(spans, text) {
  return spans.map((span) => ({
    ...span,
    start: utf16OffsetOfCodePoint(text, span.start),
    end: utf16OffsetOfCodePoint(text, span.end),
  }));
}

function assertSpanSlices(spans, slices, text, name) {
  assert.equal(slices.length, spans.length, `${name}: slice count`);
  spans.forEach((span, index) => {
    assert.equal(text.slice(span.start, span.end), slices[index], `${name}[${index}]`);
  });
}

test("the redactor agrees with the cross-surface rule parity matrix", () => {
  for (const entry of RULE_PARITY_MATRIX.cases) {
    const { name, text, scrub } = entry;
    const mode = entry.fold_mode ?? "ascii_printable";
    withHandle(parityCompile(entry), (redactor) => {
      if ("runtime_error" in entry) {
        for (const [method, call] of [
          ["scrub", () => redactor.scrub(text)],
          ["scrubFolded", () => redactor.scrubFolded(text, mode)],
          ["scrubReport", () => redactor.scrubReport(text)],
          ["findSpans", () => redactor.findSpans(text)],
          ["findSpansFolded", () => redactor.findSpansFolded(text, { mode })],
        ]) {
          refused(entry.runtime_error, call);
        }
        return;
      }
      assert.equal(redactor.scrub(text), scrub, name);
      if ("report_error" in entry) {
        if ("scrub_folded" in entry) {
          assert.equal(redactor.scrubFolded(text, mode), entry.scrub_folded, name);
        }
        for (const call of [
          () => redactor.scrubReport(text),
          () => redactor.findSpans(text),
          () => redactor.findSpansFolded(text, { mode }),
        ]) {
          refused(entry.report_error, call);
        }
        return;
      }
      // A combined case carries the wider scan expectations; each one is asserted
      // when present, so a surface that wires only the plain scrub cannot pass.
      if ("contains" in entry) {
        assert.equal(redactor.contains(text), entry.contains, name);
      }
      if ("spans" in entry) {
        const spans = redactor.findSpans(text);
        assert.deepEqual(spans, expectedUtf16Spans(entry.spans, text), name);
        if ("span_slices" in entry) {
          assertSpanSlices(spans, entry.span_slices, text, `${name}: span slices`);
        }
      }
      if ("labels" in entry) {
        assert.deepEqual(redactor.matchedLabels(text), entry.labels, name);
      }
      if ("report_counts" in entry) {
        const report = redactor.scrubReport(text);
        assert.equal(report.text, scrub, name);
        assert.deepEqual(report.counts, entry.report_counts, name);
        assert.deepEqual(report.spans, expectedUtf16Spans(entry.spans, text), name);
        if ("span_slices" in entry) {
          assertSpanSlices(report.spans, entry.span_slices, text, `${name}: report span slices`);
        }
      }
      if ("scrub_folded" in entry) {
        assert.equal(redactor.scrubFolded(text, mode), entry.scrub_folded, name);
        assert.equal(redactor.containsFolded(text, mode), entry.contains_folded, name);
        const foldedSpans = redactor.findSpansFolded(text, { mode });
        assert.deepEqual(foldedSpans, expectedUtf16Spans(entry.spans_folded, text), name);
        if ("spans_folded_slices" in entry) {
          assertSpanSlices(
            foldedSpans,
            entry.spans_folded_slices,
            text,
            `${name}: folded span slices`,
          );
        }
        if ("labels_folded" in entry) {
          assert.deepEqual(
            redactor.matchedLabelsFolded(text, { mode }),
            entry.labels_folded,
            name,
          );
        }
      }
    });
  }
  for (const entry of RULE_PARITY_MATRIX.refusals) {
    try {
      refused(entry.refusal_code ?? "invalid_spec", () => parityCompile(entry));
    } catch (error) {
      assert.fail(`${entry.name}: ${error.message}`);
    }
  }
});

test("builtin presets select a whole family as one rule", () => {
  const logFixture =
    "postgres://u:pw@h/db?password=p1 Authorization: Bearer tok123456 Bearer status-secret https://token@host";
  for (const [spec, constant] of [
    ["log:default", LOG_RULES_DEFAULT],
    ["log:all", LOG_RULES_ALL],
  ]) {
    withHandle(
      CompiledRedactor.fromRules([
        Rule.builtin("family", spec, { label: "family label" }),
      ]),
      (redactor) => {
        assert.equal(redactor.scrub(logFixture), scrubLogText(logFixture, constant), spec);
        const spans = redactor.findSpans(logFixture);
        assert.ok(spans.length > 0, spec);
        for (const span of spans) {
          assert.equal(span.rule, "family", spec);
          assert.equal(span.label, "family label", spec);
        }
        assert.deepEqual(redactor.scrubReport(logFixture).counts, {
          family: spans.length,
        });
      },
    );
  }

  const secretFixture =
    "aws=AKIAABCDEFGHIJKLMNOP commit 0123456789abcdef0123456789abcdef01234567";
  for (const [spec, constant] of [
    ["secret:default", SECRET_RULES_DEFAULT],
    ["secret:all", SECRET_RULES_ALL],
  ]) {
    withHandle(
      CompiledRedactor.fromRules([Rule.builtin("secrets", spec)]),
      (redactor) => {
        const got = redactor.findSpans(secretFixture, false).map(({ start, end }) => [start, end]);
        const want = scrubSecretsReport(secretFixture, constant).spans.map(({ start, end }) => [
          start,
          end,
        ]);
        assert.ok(got.length > 0, spec);
        assert.deepEqual(got, want, spec);
      },
    );
  }

  const piiFixture =
    "mail a@b.co call 415-555-2671 key AKIAABCDEFGHIJKLMNOP " +
    "iban DE89370400440532013000 card 4111111111111111 ssn 123-45-6789 ip 192.168.0.1";
  for (const [spec, constant] of [
    ["pii:default", PII_RULES_DEFAULT],
    ["pii:structured", PII_RULES_STRUCTURED],
    ["pii:all", PII_RULES_ALL],
  ]) {
    withHandle(
      CompiledRedactor.fromRules([Rule.builtin("pii", spec)]),
      (redactor) => {
        const got = redactor.findSpans(piiFixture, false).map(({ start, end }) => [start, end]);
        const want = scrubPiiReport(piiFixture, constant).spans.map(({ start, end }) => [
          start,
          end,
        ]);
        assert.ok(got.length > 0, spec);
        assert.deepEqual(got, want, spec);
      },
    );
  }

  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("family", "log:all", { label: "family label" }),
    ]),
    (redactor) => {
      assert.equal(redactor.scrub("Bearer status-secret"), "Bearer ***");
      assert.deepEqual(redactor.findSpans("Bearer status-secret"), [
        { rule: "family", label: "family label", start: 7, end: 20 },
      ]);
      assert.deepEqual(redactor.scrubReport("Bearer status-secret").counts, {
        family: 1,
      });
    },
  );
  // The single-stage preset splices two adjacent spans where the ordered
  // chain masks the userinfo first and deletes the remainder, as the docs
  // record.
  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("family", "log:all")]),
    (redactor) => {
      const divergent = "https://u:p@h\\nDETAIL:secret";
      assert.equal(redactor.scrub(divergent), "https://******");
      assert.equal(scrubLogText(divergent, "all"), "https://***");
    },
  );
  // The refusal names the accepted preset set, and an invented alias is never
  // silently mapped onto a real selection.
  const error = refused("invalid_rule", () =>
    CompiledRedactor.fromRules([Rule.builtin("x", "log:none")]),
  );
  for (const preset of [
    "log:default",
    "log:all",
    "secret:default",
    "secret:all",
    "pii:default",
    "pii:structured",
    "pii:all",
  ]) {
    assert.ok(error.message.includes(preset), `${preset}: ${error.message}`);
  }
  // A preset is one rule, so 256 selected families exactly fill the budget.
  withHandle(
    CompiledRedactor.fromRules(
      Array.from({ length: 256 }, (_, index) =>
        Rule.builtin(`r${index}`, "log:default"),
      ),
    ),
    (redactor) => assert.equal(redactor.scrub("clean text"), "clean text"),
  );
  refused("invalid_spec", () =>
    CompiledRedactor.fromRules(
      Array.from({ length: 257 }, (_, index) =>
        Rule.builtin(`r${index}`, "log:default"),
      ),
    ),
  );
});

test("literals rules order each start longest first and refuse invalid sets", () => {
  withHandle(
    CompiledRedactor.fromRules([Rule.literals("known", ["foo", "foo_bar"])]),
    (nested) => {
      // The nested shorter literal is suppressed at the same start.
      assert.deepEqual(nested.findSpans("foo_bar", false), [
        { rule: "known", label: "known", start: 0, end: 7 },
      ]);
      assert.equal(nested.scrub("foo_bar"), "***");
    },
  );
  withHandle(
    CompiledRedactor.fromRules([Rule.literals("known", ["foo_bar", "bar_baz"])]),
    (overlapping) => {
      // A partially overlapping pair unions fail closed.
      assert.equal(overlapping.scrub("foo_bar_baz"), "***");
    },
  );
  withHandle(
    CompiledRedactor.fromRules([
      Rule.literals("exempt", ["bar", "bar_baz"], { allowExact: ["bar_baz"] }),
    ]),
    (exempt) => {
      // An allowlisted longer literal does not hide the shorter one inside it.
      assert.equal(exempt.scrub("bar_baz"), "***_baz");
    },
  );
  withHandle(
    CompiledRedactor.fromRules([Rule.literals("folded", ["TeSt"], { caseInsensitive: true })]),
    (folded) => {
      assert.equal(folded.scrub("test TEST"), "*** ***");
      assert.equal(folded.contains("TeSt"), true);
      assert.equal(folded.contains("nothing here"), false);
    },
  );

  // The strict `null` refusals: an explicit null for the case flag is a spec
  // error, never a silent `false`; a null set is refused rather than defaulted.
  refused("invalid_spec", () =>
    CompiledRedactor.fromJson(
      JSON.stringify({ rules: [{ kind: "literals", name: "k", literals: ["a"], case_insensitive: null }] }),
    ),
  );
  refused("invalid_spec", () =>
    CompiledRedactor.fromJson(
      JSON.stringify({ rules: [{ kind: "literals", name: "k", literals: null }] }),
    ),
  );
  refused("invalid_spec", () =>
    CompiledRedactor.fromRules([Rule.literals("empty", [])]),
  );
  refused("invalid_spec", () =>
    CompiledRedactor.fromRules([Rule.literals("blank", ["a", ""])]),
  );
  // No capture, so a capture-preserving replacement is refused.
  refused("invalid_spec", () =>
    CompiledRedactor.fromRules([
      Rule.literals("masked", ["a"], { replace: Replace.maskCapture() }),
    ]),
  );
});

test("exactKeys case-insensitivity and multi-builtin redactor composition", () => {
  const redacted = "[REDACTED]";
  withHandle(
    CompiledKeyMatcher.fromKeys(TELEMETRY_KEYS, {
      matchMode: "segment",
      separators: "._-",
      exactKeys: ["internalticket"],
    }),
    (matcher) => {
      assert.equal(matcher.isSensitive("internalTicket"), true);
      assert.equal(matcher.matchingKey("internalTicket"), "internalticket");
      assert.equal(matcher.isSensitive("x.internalTicket"), false);
    },
  );

  withHandle(
    CompiledRedactor.fromRules(
      [
        Rule.builtin("pem", "log:pem_key_truncated"),
        Rule.builtin("userinfo", "log:uri_userinfo"),
        Rule.builtin("auth", "log:auth_headers"),
        Rule.builtin("jwt", "log:jwt_tokens"),
        Rule.builtin("email", "pii:contact_email"),
        Rule.builtin("airtable", "secret:airtable_token"),
        Rule.builtin("sendgrid", "secret:sendgrid_key"),
        Rule.builtin("webhook", "secret:webhook_secret"),
      ],
      { defaultReplace: redacted },
    ),
    (redactor) => {
      const airtable = `pat${"A".repeat(14)}.${"0123456789abcdef".repeat(4)}`;
      const sendgrid = `SG.${"B".repeat(22)}.${"C".repeat(43)}`;
      const webhook = `whsec_${"D".repeat(32)}`;

      // uri_userinfo and contact_email overlap on `hunter2@example.test`; fail-closed
      // union redacts the credential with no fragment left in clear.
      assert.equal(
        redactor.scrub("https://worker:hunter2@example.test/jobs/1"),
        `https://worker:${redacted}/jobs/1`,
      );
      // Bearer tokens >= 16 bytes scrub, while prose stays intact.
      assert.equal(redactor.scrub("Bearer abc123secret456789"), `Bearer ${redacted}`);
      assert.equal(redactor.scrub("bearer of bad news"), "bearer of bad news");

      assert.equal(redactor.scrub("notify ada@example.test"), `notify ${redacted}`);
      assert.equal(redactor.scrub(JWT), redacted);
      assert.equal(redactor.scrub(PEM_BLOCK), redacted);
      assert.equal(redactor.scrub(TRUNCATED_PEM), `failed parsing ${redacted}`);
      assert.equal(redactor.scrub(airtable), redacted);
      assert.equal(redactor.scrub(sendgrid), redacted);
      assert.equal(redactor.scrub(webhook), redacted);

      const clean = "POST /v1/realms/abc/records completed in 42 ms";
      assert.equal(redactor.scrub(clean), clean);
    },
  );
});

test("a log:uri_userinfo_full builtin masks the whole userinfo with UTF-16 spans", () => {
  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("userinfo_full", "log:uri_userinfo_full")]),
    (redactor) => {
      // The widest userinfo mode: a passwordless authority masks too, while an
      // empty or colon-only userinfo and a host-only authority stay as they are.
      assert.equal(redactor.scrub("https://token@host"), "https://***@host");
      assert.equal(redactor.scrub("postgres://u:pw@db/x"), "postgres://***@db/x");
      for (const untouched of [
        "https://@host",
        "https://:@host",
        "https://example.com:8080/api",
      ]) {
        assert.equal(redactor.scrub(untouched), untouched);
        assert.deepEqual(redactor.findSpans(untouched), []);
      }

      // An astral scalar before the URL: the span is two UTF-16 units wide, so a
      // caller slicing with it recovers the userinfo it replaced.
      const text = "🔐 https://token@host";
      const report = redactor.scrubReport(text);
      assert.equal(report.text, "🔐 https://***@host");
      assert.equal(report.spans.length, 1);
      const [span] = report.spans;
      assert.equal(text.slice(span.start, span.end), "token");
      assert.deepEqual(redactor.findSpans(text), report.spans);
    },
  );
});

test("a staged userinfo then contact-email pipeline keeps a ported origin's field for stage 1", () => {
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("userinfo_full", "log:uri_userinfo_full", { stage: 0 }),
      Rule.builtin("email", "pii:contact_email", { stage: 1, replace: "[REDACTED]" }),
    ]),
    (redactor) => {
      for (const field of ["&", ";", ","]) {
        const text = `url=https://example.test:8080${field}email=ada@example.test`;
        assert.equal(
          redactor.scrub(text),
          `url=https://example.test:8080${field}email=[REDACTED]`,
          text,
        );
      }
      const ported = "url=https://token@host:8080&email=ada@example.test";
      assert.equal(
        redactor.scrub(ported),
        "url=https://***@host:8080&email=[REDACTED]",
      );
      assert.equal(redactor.scrub(ported).includes("token"), false);
    },
  );
});

test("a log:bare_bearer builtin masks token-shaped values with UTF-16 spans", () => {
  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("bearer", "log:bare_bearer")]),
    (redactor) => {
      // The opt-in rule covers the short and digit-free credentials the
      // conservative `log:auth_headers` bare guard spares, and nothing else.
      assert.equal(redactor.scrub("Bearer status-secret"), "Bearer ***");
      assert.equal(redactor.scrub("Bearer ab1234"), "Bearer ***");
      for (const untouched of [
        "bearer status-secret",
        "Bearer secretword",
        "Bearer Authorization: Bearer short",
      ]) {
        assert.equal(redactor.scrub(untouched), untouched);
        assert.deepEqual(redactor.findSpans(untouched), []);
      }

      // An astral scalar before the value: the span is two UTF-16 units wide,
      // so a caller slicing with it recovers the token it replaced.
      const text = "🔐 Bearer status-secret";
      const report = redactor.scrubReport(text);
      assert.equal(report.text, "🔐 Bearer ***");
      assert.equal(report.spans.length, 1);
      const [span] = report.spans;
      assert.equal(text.slice(span.start, span.end), "status-secret");
      assert.deepEqual(redactor.findSpans(text), report.spans);
    },
  );
});

test("a compiled bare Bearer lane masks delimiter-terminated credentials with UTF-16 spans", () => {
  // The four reported shapes reach every compiled bare lane. The isolated lanes
  // leave the surrounding prose alone; the whole-log preset also runs the query
  // lane, which masks the scheme in the callback URL, so no plaintext credential
  // survives either way.
  const reported = [
    [
      "upstream said Bearer abc123secret: token expired",
      "upstream said Bearer ***: token expired",
      "upstream said Bearer ***: token expired",
    ],
    ["retry with Bearer abc123secret!", "retry with Bearer ***!", "retry with Bearer ***!"],
    ["Bearer abc123secret#", "Bearer ***#", "Bearer ***#"],
    [
      "callback url=https://api.test/cb?auth=Bearer abc123secret&",
      "callback url=https://api.test/cb?auth=Bearer ***&",
      "callback url=https://api.test/cb?auth=*** ***&",
    ],
  ];
  for (const spec of ["log:bare_bearer", "log:bare_bearer_strict", "log:all"]) {
    withHandle(
      CompiledRedactor.fromRules([Rule.builtin("bearer", spec)]),
      (redactor) => {
        for (const [text, bare, all] of reported) {
          const expected = spec === "log:all" ? all : bare;
          assert.equal(redactor.scrub(text), expected, `${spec}: ${text}`);
          assert.equal(redactor.scrub(text).includes("abc123secret"), false, `${spec}: ${text}`);
          // The masked form is the fixed point: `*` is neither a token byte nor
          // a right boundary, so the delimiter alone never re-arms the scan.
          assert.equal(redactor.scrub(expected), expected, `${spec}: ${expected}`);
        }

        // A punctuation delimiter after the credential must not shift the span.
        // A non-ASCII prefix (two UTF-16 units for an astral scalar, one for an
        // accented letter) makes the byte and code-unit offsets differ, so the
        // exact reported bounds and the slice back out of the input both prove
        // the unit.
        for (const [text, expected, start, end] of [
          ["\u{1f510} retry with Bearer abc123secret!", "\u{1f510} retry with Bearer ***!", 21, 33],
          ["\u{e9} Bearer abc123secret: tail", "\u{e9} Bearer ***: tail", 9, 21],
          ["\u{65e5}\u{672c}\u{8a9e} Bearer abc123secret#", "\u{65e5}\u{672c}\u{8a9e} Bearer ***#", 11, 23],
          ["\u{1f510}\u{e9} Bearer abc123secret&", "\u{1f510}\u{e9} Bearer ***&", 11, 23],
        ]) {
          const report = redactor.scrubReport(text);
          assert.equal(report.text, expected, `${spec}: ${text}`);
          assert.equal(report.spans.length, 1, `${spec}: ${text}`);
          const [span] = report.spans;
          assert.equal(span.start, start, `${spec}: ${text}`);
          assert.equal(span.end, end, `${spec}: ${text}`);
          assert.equal(span.rule, "bearer", `${spec}: ${text}`);
          assert.equal(text.slice(start, end), "abc123secret", `${spec}: ${text}`);
          assert.deepEqual(redactor.findSpans(text), report.spans, `${spec}: ${text}`);
          assert.equal(redactor.contains(expected), false, `${spec}: ${expected}`);
        }
      },
    );
  }
});

test("a log:uri_query_creds_bare builtin masks bare query pairs with UTF-16 spans", () => {
  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("query_bare", "log:uri_query_creds_bare")]),
    (redactor) => {
      assert.equal(redactor.scrub("key=sekret123"), "key=***");
      assert.equal(redactor.scrub("a=1&token=tok123"), "a=1&token=***");
      for (const untouched of [" key=sekret123", "xkey=sekret123"]) {
        assert.equal(redactor.scrub(untouched), untouched);
        assert.deepEqual(redactor.findSpans(untouched), []);
      }

      const text = "🔐&token=tok123";
      const report = redactor.scrubReport(text);
      assert.equal(report.text, "🔐&token=***");
      assert.equal(report.spans.length, 1);
      const [span] = report.spans;
      assert.equal(text.slice(span.start, span.end), "tok123");
      assert.deepEqual(redactor.findSpans(text), report.spans);
    },
  );
});

test("a log:auth_headers_extended builtin masks extended auth shapes with UTF-16 spans", () => {
  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("auth_ext", "log:auth_headers_extended")]),
    (redactor) => {
      assert.equal(
        redactor.scrub("Proxy-Authorization: Basic dXNlcjpwYXNz"),
        "Proxy-Authorization: Basic ***",
      );
      assert.equal(
        redactor.scrub('Authorization: Digest realm="x", username=, response="deadbeef"'),
        "Authorization: Digest ***",
      );
      assert.equal(redactor.scrub("Authorization: abcdefghijklmnop1234"), "Authorization: ***");
      for (const untouched of [
        "Authorization: InvalidSignature",
        "X-Authorization: Bearer abcdef123456",
      ]) {
        assert.equal(redactor.scrub(untouched), untouched);
        assert.deepEqual(redactor.findSpans(untouched), []);
      }

      const text = "🔐 Proxy-Authorization: Basic dXNlcjpwYXNz";
      const report = redactor.scrubReport(text);
      assert.equal(report.text, "🔐 Proxy-Authorization: Basic ***");
      assert.equal(report.spans.length, 1);
      const [span] = report.spans;
      assert.equal(text.slice(span.start, span.end), "dXNlcjpwYXNz");
      assert.deepEqual(redactor.findSpans(text), report.spans);
    },
  );
});

test("an ambiguous unknown scheme masks its whole value atomically in the compiled redactor", () => {
  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("auth", "log:auth_headers_extended")]),
    (redactor) => {
      const text = "Authorization: AbcdefGhijKlmnop token=SECRETALPHA";
      assert.equal(redactor.scrub(text), "Authorization: ***");
      assert.deepEqual(redactor.findSpans(text), [
        { rule: "auth", label: "auth", start: 15, end: 49 },
      ]);
      assert.equal(text.slice(15, 49), "AbcdefGhijKlmnop token=SECRETALPHA");
      assert.equal(
        redactor.scrub("Authorization: AbcdefGhijKlmnop ***"),
        "Authorization: *** ***",
      );
      assert.deepEqual(redactor.findSpans("Authorization: AbcdefGhijKlmnop ***"), [
        { rule: "auth", label: "auth", start: 15, end: 31 },
      ]);
    },
  );
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("auth", "log:auth_headers_extended", {
        allowExact: ["AbcdefGhijKlmnop token=SECRETALPHA"],
      }),
    ]),
    (redactor) => {
      const text = "Authorization: AbcdefGhijKlmnop token=SECRETALPHA";
      assert.equal(redactor.scrub(text), text);
      assert.deepEqual(redactor.findSpans(text), []);
    },
  );
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("auth", "log:auth_headers_extended", {
        allowExact: ["token=SECRETALPHA"],
      }),
    ]),
    (redactor) => {
      const text = "Authorization: AbcdefGhijKlmnop token=SECRETALPHA";
      assert.equal(redactor.scrub(text), "Authorization: ***");
      assert.deepEqual(redactor.findSpans(text), [
        { rule: "auth", label: "auth", start: 15, end: 49 },
      ]);
    },
  );
  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("auth", "log:default")]),
    (redactor) => {
      const text =
        "Authorization: Bearer abc\nX-Authorization: CustomSchemeSignature token=secret";
      const want = "Authorization: Bearer ***\nX-Authorization: ***";
      assert.equal(redactor.scrub(text), want);
      assert.equal(redactor.scrubFolded(text, "renderless"), want);
      assert.equal(redactor.scrubFolded(want, "renderless"), want);
      const nested =
        "Authorization: Bearer X-Authorization: CustomSchemeSignature token=secret";
      assert.equal(redactor.scrub(nested), "Authorization: Bearer X-Authorization: ***");
      assert.equal(
        redactor.scrubFolded(nested, "renderless"),
        "Authorization: Bearer X-Authorization: ***",
      );
    },
  );
});

test("a log:auth_headers_strict builtin resolves one credential and keeps prose", () => {
  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("narrow", "log:auth_headers_strict")]),
    (redactor) => {
      // The astral prefix makes the reported span differ between UTF-8 bytes
      // and UTF-16 code units, so the slice proves the unit.
      const text = "🔐 Authorization: Bearer super-secret-jwt db connection dropped";
      assert.equal(
        redactor.scrub(text),
        "🔐 Authorization: Bearer *** db connection dropped",
      );
      const report = redactor.scrubReport(text);
      assert.deepEqual(report.spans, [{ rule: "narrow", label: "narrow", start: 25, end: 41 }]);
      const [span] = report.spans;
      assert.equal(text.slice(span.start, span.end), "super-secret-jwt");
      assert.deepEqual(redactor.findSpans(text), report.spans);

      // A malformed value still fails closed, whatever prose follows.
      assert.equal(
        redactor.scrub('Authorization: Bearer "unclosed secret'),
        "Authorization: Bearer ***",
      );
      assert.equal(
        redactor.scrub("Authorization: Bearer )secret"),
        "Authorization: Bearer ***",
      );
    },
  );
});

test("an allowlisted strict credential survives whole and its neighbour still masks", () => {
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("narrow", "log:auth_headers_strict", { allowExact: ["public_tok"] }),
    ]),
    (redactor) => {
      const spared = "Authorization: Bearer public_tok db prose";
      assert.equal(redactor.scrub(spared), spared);
      assert.deepEqual(redactor.findSpans(spared), []);

      const text = `${spared}\nAuthorization: Bearer private_tok db prose`;
      assert.equal(
        redactor.scrub(text),
        `${spared}\nAuthorization: Bearer *** db prose`,
      );
      const spans = redactor.findSpans(text);
      assert.deepEqual(spans, [{ rule: "narrow", label: "narrow", start: 64, end: 75 }]);
      const [span] = spans;
      assert.equal(text.slice(span.start, span.end), "private_tok");
    },
  );
});

test("staged auth header lanes resolve one credential per stage", () => {
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("wide", "log:auth_headers_extended", { stage: 0 }),
      Rule.builtin("narrow", "log:auth_headers_strict", { stage: 1 }),
    ]),
    (staged) => {
      const prose = "Authorization: Bearer super-secret-jwt db connection dropped";
      assert.equal(staged.scrub(prose), "Authorization: Bearer *** db connection dropped");

      withHandle(
        CompiledRedactor.fromRules([Rule.builtin("narrow", "log:auth_headers_strict")]),
        (oneShot) => {
          // A nested known scheme is where the lanes part: the strict lane
          // alone fails the whole value closed, while the extended stage masks
          // the inner scheme token first and the strict stage then preserves
          // whatever follows the already-masked credential.
          for (const [text, strictOutput, stagedOutput] of [
            [
              "Authorization: Bearer Token status=500",
              "Authorization: Bearer ***",
              "Authorization: Bearer *** status=500",
            ],
            [
              "Authorization: Bearer Token mac=secret",
              "Authorization: Bearer ***",
              "Authorization: Bearer *** mac=secret",
            ],
            [
              "Authorization: Bearer Token Bearer: abcdef",
              "Authorization: Bearer *** abcdef",
              "Authorization: Bearer *** Bearer: abcdef",
            ],
          ]) {
            assert.equal(oneShot.scrub(text), strictOutput, text);
            assert.equal(staged.scrub(text), stagedOutput, `${text} staged`);
            // The extended stage owns the nested scheme token and the strict
            // stage has nothing left to report.
            assert.deepEqual(
              staged.findSpans(text),
              [{ rule: "wide", label: "wide", start: 22, end: 27 }],
              `${text} staged spans`,
            );
          }
        },
      );
    },
  );
});

test("a log:uri_userinfo_passwordless builtin masks passwordless authorities with UTF-16 spans", () => {
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("userinfo_passwordless", "log:uri_userinfo_passwordless"),
    ]),
    (redactor) => {
      assert.equal(redactor.scrub("https://token@host"), "https://***@host");
      assert.equal(
        redactor.scrub("postgres://worker@db.internal:5432/prod"),
        "postgres://***@db.internal:5432/prod",
      );
      for (const untouched of [
        "https://user:pass@host",
        "https://@host",
        "https://example.com:8080/api",
      ]) {
        assert.equal(redactor.scrub(untouched), untouched);
        assert.deepEqual(redactor.findSpans(untouched), []);
      }

      // A ported authority still masks the token: the glued `key=` field ends
      // the authority instead of making the field's `@` the userinfo end.
      for (const field of ["&", ";", ","]) {
        const text = `https://token@host:8080${field}email=ada@example.test`;
        const expected = `https://***@host:8080${field}email=ada@example.test`;
        assert.equal(redactor.scrub(text), expected, text);
        const spans = redactor.findSpans(text);
        assert.equal(spans.length, 1, text);
        assert.equal(text.slice(spans[0].start, spans[0].end), "token", text);
      }

      const text = "🔐 https://token@host";
      const report = redactor.scrubReport(text);
      assert.equal(report.text, "🔐 https://***@host");
      assert.equal(report.spans.length, 1);
      const [span] = report.spans;
      assert.equal(text.slice(span.start, span.end), "token");
      assert.deepEqual(redactor.findSpans(text), report.spans);
    },
  );
});

test("a log:api_key_headers builtin masks a comma-OWS list with UTF-16 spans", () => {
  for (const spec of ["log:api_key_headers", "log:all"]) {
    withHandle(
      CompiledRedactor.fromRules([Rule.builtin("keys", spec, { label: "api key" })]),
      (redactor) => {
        // A whole comma-OWS list is one credential span, preserved prefixes
        // traverse empty elements, and compact commas keep the original
        // pre-comma span geometry.
        for (const [text, expected, masked] of [
          ["x-api-key: k1, k2 request_id=abc", "x-api-key: *** request_id=abc", "k1, k2"],
          ["x-api-key: ***, , k2", "x-api-key: ***, , ***", "k2"],
          ["x-api-key: k1,, request_id=abc", "x-api-key: ***, request_id=abc", "k1,"],
          ["x-api-key: k1, , request_id=abc", "x-api-key: ***, request_id=abc", "k1, "],
          // An astral scalar before the header occupies two UTF-16 units, so
          // slicing with the reported offsets recovers the list it replaced.
          [
            "\u{1f510} x-api-key: k1, k2 request_id=abc",
            "\u{1f510} x-api-key: *** request_id=abc",
            "k1, k2",
          ],
        ]) {
          assert.equal(redactor.scrub(text), expected, `${spec}: ${text}`);
          const report = redactor.scrubReport(text);
          assert.equal(report.text, expected, `${spec}: ${text}`);
          assert.deepEqual(report.counts, { keys: 1 }, `${spec}: ${text}`);
          assert.equal(report.spans.length, 1, `${spec}: ${text}`);
          const [span] = report.spans;
          assert.equal(span.rule, "keys", `${spec}: ${text}`);
          assert.equal(span.label, "api key", `${spec}: ${text}`);
          assert.equal(text.slice(span.start, span.end), masked, `${spec}: ${text}`);
          assert.deepEqual(redactor.findSpans(text), report.spans, `${spec}: ${text}`);
          // The compiled lane leaves its own output alone, so a second pass
          // finds nothing to mask.
          assert.equal(redactor.scrub(expected), expected, `${spec}: ${expected}`);
          assert.deepEqual(redactor.findSpans(expected), [], `${spec}: ${expected}`);
        }
      },
    );
  }

  // The lane is opt-in on the compiled surface too.
  const list = "x-api-key: k1, k2 request_id=abc";
  withHandle(CompiledRedactor.fromRules([Rule.builtin("keys", "log:default")]), (redactor) => {
    assert.equal(redactor.scrub(list), list);
    assert.deepEqual(redactor.findSpans(list), []);
  });
});

test("a compiled log lane reports UTF-16 spans for quoted strict lists and comma-joined cookies", () => {
  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("keys", "log:api_key_headers")]),
    (redactor) => {
      const text = '🔐 x-api-key: "KEY_ONE", "KEY_TWO"';
      const expected = "🔐 x-api-key: ***";
      assert.equal(redactor.scrub(text), expected);
      assert.equal(redactor.scrub(expected), expected);
      assert.equal(redactor.contains(text), true);
      assert.equal(redactor.contains(expected), false);
      const report = redactor.scrubReport(text);
      assert.equal(report.text, expected);
      assert.deepEqual(report.counts, { keys: 1 });
      assert.equal(report.spans.length, 1);
      const [span] = report.spans;
      assert.equal(span.rule, "keys");
      assert.equal(text.slice(span.start, span.end), '"KEY_ONE", "KEY_TWO"');
      assert.deepEqual(redactor.findSpans(text), report.spans);
      assert.deepEqual(redactor.findSpans(expected), []);
      assert.deepEqual(redactor.matchedLabels(text), ["keys"]);

      const jsonText = '{"detail": "failed x-api-key: \\"KEY_ONE\\", \\"KEY_TWO\\"", "user": "ada"}';
      const jsonOut = redactor.scrub(jsonText);
      assert.equal(jsonOut, '{"detail": "failed x-api-key: ***", "user": "ada"}');
      assert.deepEqual(JSON.parse(jsonOut), { detail: "failed x-api-key: ***", user: "ada" });
    },
  );

  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("narrow", "log:auth_headers_strict")]),
    (redactor) => {
      const text = '🔐 Authorization: CustomScheme k1, "value"';
      const expected = "🔐 Authorization: ***";
      assert.equal(redactor.scrub(text), expected);
      assert.equal(redactor.scrub(expected), expected);
      const report = redactor.scrubReport(text);
      assert.equal(report.text, expected);
      assert.deepEqual(report.counts, { narrow: 1 });
      assert.equal(report.spans.length, 1);
      const [span] = report.spans;
      assert.equal(text.slice(span.start, span.end), 'CustomScheme k1, "value"');
      assert.deepEqual(redactor.findSpans(text), report.spans);
      assert.deepEqual(redactor.findSpans(expected), []);
    },
  );

  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("cookie", "log:cookie_headers")]),
    (redactor) => {
      for (const [text, expected, masked] of [
        [
          '🔐 Cookie: theme="dark", session=SECRETVALUE',
          "🔐 Cookie: ***",
          'theme="dark", session=SECRETVALUE',
        ],
        [
          '🔐 Cookie: prefs="v1", "opaque_cookie_val", session=SECRETVALUE',
          "🔐 Cookie: ***",
          'prefs="v1", "opaque_cookie_val", session=SECRETVALUE',
        ],
        ['🔐 Cookie: theme="dark", status=500', "🔐 Cookie: ***", 'theme="dark", status=500'],
        [
          '🔐 Cookie: theme="dark", "user": "ada"',
          '🔐 Cookie: ***, "user": "ada"',
          'theme="dark"',
        ],
      ]) {
        assert.equal(redactor.scrub(text), expected, text);
        assert.equal(redactor.scrub(expected), expected, text);
        const report = redactor.scrubReport(text);
        assert.equal(report.text, expected, text);
        assert.deepEqual(report.counts, { cookie: 1 }, text);
        assert.equal(report.spans.length, 1, text);
        const [span] = report.spans;
        assert.equal(text.slice(span.start, span.end), masked, text);
        assert.deepEqual(redactor.findSpans(text), report.spans, text);
        assert.deepEqual(redactor.findSpans(expected), [], text);
      }

      const jsonText = '{"msg": "hdr Cookie: theme=\'dark\', session=SECRET", "user": "ada"}';
      const jsonOut = redactor.scrub(jsonText);
      assert.equal(jsonOut, '{"msg": "hdr Cookie: ***", "user": "ada"}');
      assert.deepEqual(JSON.parse(jsonOut), { msg: "hdr Cookie: ***", user: "ada" });
    },
  );
});

test("a compiled log lane reports UTF-16 spans for serialized array elements", () => {
  const lanes = [
    [
      "log:cookie_headers",
      "cookie",
      '🔐 {"set-cookie": ["session=SECRET; Path=/"], "user": "ada"}',
      '🔐 {"set-cookie": ["***"], "user": "ada"}',
      ["session=SECRET; Path=/"],
    ],
    [
      "log:api_key_headers",
      "keys",
      '🔐 {"x-api-key": ["😀SECRET1", "éSECRET2"], "user": "ada"}',
      '🔐 {"x-api-key": ["***", "***"], "user": "ada"}',
      ["😀SECRET1", "éSECRET2"],
    ],
    [
      "log:auth_headers",
      "auth",
      '🔐 {"authorization": ["Bearer A", "Bearer B"], "user": "ada"}',
      '🔐 {"authorization": ["Bearer ***", "Bearer ***"], "user": "ada"}',
      ["A", "B"],
    ],
    [
      "log:auth_headers_extended",
      "auth",
      '🔐 {"authorization": ["DPoP t1", "prose"], "user": "ada"}',
      '🔐 {"authorization": ["DPoP ***", "prose"], "user": "ada"}',
      ["t1"],
    ],
    [
      "log:auth_headers_strict",
      "auth",
      '🔐 {"authorization": ["Bearer t1", "Custom t2"], "user": "ada"}',
      '🔐 {"authorization": ["Bearer ***", "***"], "user": "ada"}',
      ["t1", "Custom t2"],
    ],
  ];
  for (const [spec, name, text, expected, slices] of lanes) {
    withHandle(
      CompiledRedactor.fromRules([Rule.builtin(name, spec, { label: name })]),
      (redactor) => {
        assert.equal(redactor.scrub(text), expected, spec);
        assert.equal(redactor.scrub(expected), expected, spec);
        assert.equal(redactor.contains(text), true, spec);
        assert.equal(redactor.contains(expected), false, spec);
        const report = redactor.scrubReport(text);
        assert.equal(report.text, expected, spec);
        assert.deepEqual(report.counts, { [name]: slices.length }, spec);
        const recovered = report.spans.map((span) => text.slice(span.start, span.end));
        assert.deepEqual(recovered, slices, spec);
        assert.deepEqual(redactor.findSpans(text), report.spans, spec);
        assert.deepEqual(redactor.findSpans(expected), [], spec);
        assert.deepEqual(redactor.matchedLabels(text), [name], spec);
        assert.ok(JSON.parse(expected.slice(3)), spec);
      },
    );
  }

  const obj = { "x-api-key": ["a", "b"], user: "ada" };
  const expectedObj = { "x-api-key": ["***", "***"], user: "ada" };
  const serializers = {
    compact: [JSON.stringify(obj), JSON.stringify(expectedObj)],
    pretty_lf: [JSON.stringify(obj, null, 2), JSON.stringify(expectedObj, null, 2)],
    pretty_crlf: [
      JSON.stringify(obj, null, 2).replaceAll("\n", "\r\n"),
      JSON.stringify(expectedObj, null, 2).replaceAll("\n", "\r\n"),
    ],
    depth1: [JSON.stringify(JSON.stringify(obj)), JSON.stringify(JSON.stringify(expectedObj))],
  };
  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("keys", "log:api_key_headers")]),
    (redactor) => {
      for (const [serializer, [text, expected]] of Object.entries(serializers)) {
        assert.equal(redactor.scrub(text), expected, serializer);
        assert.equal(redactor.scrub(expected), expected, serializer);
        const decoded = serializer === "depth1" ? JSON.parse(JSON.parse(expected)) : JSON.parse(expected);
        assert.deepEqual(decoded, expectedObj, serializer);
      }
    },
  );

  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("keys", "log:api_key_headers", {
        allowPrefixes: ["public-"],
        allowExact: ["also-ok"],
      }),
    ]),
    (redactor) => {
      const text = '{"x-api-key": ["public-a", "secret-1", "also-ok"], "user": "ada"}';
      const expected = '{"x-api-key": ["public-a", "***", "also-ok"], "user": "ada"}';
      assert.equal(redactor.scrub(text), expected);
      const report = redactor.scrubReport(text);
      assert.equal(report.text, expected);
      assert.deepEqual(report.counts, { keys: 1 });
      assert.equal(report.spans.length, 1);
      assert.equal(text.slice(report.spans[0].start, report.spans[0].end), "secret-1");
      assert.equal(redactor.scrub(expected), expected);
    },
  );

  const replacementText = '{"x-api-key": ["SECRETALPHA", "SECRETBETA"], "user": "ada"}';
  for (const [replace, expectedValue] of [
    ["<redacted>", "<redacted>"],
    [Replace.template("<{rule}>"), "<keys>"],
  ]) {
    withHandle(
      CompiledRedactor.fromRules([Rule.builtin("keys", "log:api_key_headers", { replace })]),
      (redactor) => {
        const out = redactor.scrub(replacementText);
        assert.equal(out.includes("SECRETALPHA"), false);
        assert.equal(out.includes("SECRETBETA"), false);
        assert.deepEqual(JSON.parse(out), {
          "x-api-key": [expectedValue, expectedValue],
          user: "ada",
        });
      },
    );
  }
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("keys", "log:api_key_headers", { replace: Replace.token("tok") }),
    ]),
    (redactor) => {
      const tokenized = JSON.parse(redactor.scrub(replacementText))["x-api-key"];
      assert.notEqual(tokenized[0], tokenized[1]);
      assert.ok(tokenized.every((value) => value.startsWith("tok~")));
    },
  );

  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("keys", "log:api_key_headers")], { maxSpans: 1 }),
    (redactor) => {
      assert.equal(
        redactor.scrub('{"x-api-key": ["secret-1"], "user": "ada"}'),
        '{"x-api-key": ["***"], "user": "ada"}',
      );
      const two = '{"x-api-key": ["secret-1", "secret-2"], "user": "ada"}';
      refused("span_limit_exceeded", () => redactor.scrub(two));
      refused("span_limit_exceeded", () => redactor.scrubReport(two));
      refused("span_limit_exceeded", () => redactor.findSpans(two));
      assert.equal(redactor.contains(two), true);
    },
  );

  const combined =
    '🔐 {"authorization": ["Bearer SECRETALPHA", "Custom SECRETBETA"], "x-api-key": ["SECRETGAMMA"], "set-cookie": ["session=SECRETDELTA; Path=/"], "user": "ada"}';
  const combinedExpected =
    '🔐 {"authorization": ["Bearer ***", "***"], "x-api-key": ["***"], "set-cookie": ["***"], "user": "ada"}';
  withHandle(CompiledRedactor.fromRules([Rule.builtin("all", "log:all")]), (all) => {
    withHandle(
      CompiledRedactor.fromRules([
        Rule.builtin("cookie", "log:cookie_headers", { stage: 3 }),
        Rule.builtin("keys", "log:api_key_headers", { stage: 2 }),
        Rule.builtin("strict", "log:auth_headers_strict", { stage: 1 }),
        Rule.builtin("auth", "log:auth_headers", { stage: 0 }),
      ]),
      (reversed) => {
        for (const [name, redactor] of [
          ["log:all", all],
          ["reversed", reversed],
        ]) {
          const out = redactor.scrub(combined);
          assert.equal(out, combinedExpected, name);
          for (const secret of ["SECRETALPHA", "SECRETBETA", "SECRETGAMMA", "SECRETDELTA"]) {
            assert.equal(out.includes(secret), false, `${name} leaked ${secret}`);
          }
          assert.equal(redactor.scrub(combinedExpected), combinedExpected, name);
          assert.deepEqual(redactor.findSpans(combinedExpected), [], name);
        }
      },
    );
  });
});

test("an api-key prefix allowlist does not exempt later list elements", () => {
  for (const spec of ["log:api_key_headers", "log:all"]) {
    withHandle(
      CompiledRedactor.fromRules([Rule.builtin("keys", spec, { allowPrefixes: ["public-"] })]),
      (redactor) => {
        const text = "x-api-key: public-abc, private-secret request_id=abc";
        assert.equal(redactor.scrub(text), "x-api-key: public-abc, *** request_id=abc");
        assert.equal(redactor.contains(text), true);
        assert.deepEqual(redactor.findSpans(text), [
          { start: 23, end: 37, rule: "keys", label: "keys" },
        ]);
        const expected = "x-api-key: public-abc, *** request_id=abc";
        assert.equal(redactor.scrub(expected), expected);
        assert.equal(redactor.contains(expected), false);

        const repeated = "x-api-key: public-a, public-b, private-secret request_id=abc";
        assert.equal(
          redactor.scrub(repeated),
          "x-api-key: public-a, public-b, *** request_id=abc",
        );
        assert.deepEqual(redactor.findSpans(repeated), [
          { start: 31, end: 45, rule: "keys", label: "keys" },
        ]);

        const preserved = "x-api-key: public-a, *** , private-secret request_id=abc";
        assert.equal(redactor.scrub(preserved), "x-api-key: public-a, *** , *** request_id=abc");
        assert.deepEqual(redactor.findSpans(preserved), [
          { start: 27, end: 41, rule: "keys", label: "keys" },
        ]);

        // Escaped commas and quoted frames are value content, not list separators.
        for (const atomic of [
          String.raw`x-api-key: public-a\,private-secret request_id=abc`,
          'x-api-key: "public-a, private-secret"',
          String.raw`x-api-key: \"public-a, private-secret\"`,
          "curl -H 'x-api-key: public-a, private-secret'",
        ]) {
          assert.equal(redactor.scrub(atomic), atomic);
          assert.equal(redactor.contains(atomic), false);
          assert.deepEqual(redactor.findSpans(atomic), []);
        }
      },
    );
  }
});

test("a strict auth prefix allowlist does not exempt later list elements", () => {
  // A prefix exemption on the leading element of a bare comma-OWS list must not
  // spare the elements after it, on the named lane and through log:all alike.
  for (const spec of ["log:auth_headers_strict", "log:all"]) {
    for (const [allowPrefixes, text, expected, masked] of [
      [
        ["CustomScheme public-"],
        "Authorization: CustomScheme public-a, secret-b",
        "Authorization: CustomScheme public-a, ***",
        "secret-b",
      ],
      [
        ["CustomScheme public-"],
        "Authorization: CustomScheme public-a, token=secret",
        "Authorization: CustomScheme public-a, ***",
        "token=secret",
      ],
      [
        ["public-"],
        "Authorization: public-a, secret-b",
        "Authorization: public-a, ***",
        "secret-b",
      ],
    ]) {
      withHandle(
        CompiledRedactor.fromRules([Rule.builtin("auth", spec, { allowPrefixes })]),
        (redactor) => {
          assert.equal(redactor.scrub(text), expected, `${spec}: ${text}`);
          assert.equal(redactor.contains(text), true, `${spec}: ${text}`);
          const report = redactor.scrubReport(text);
          assert.equal(report.text, expected, `${spec}: ${text}`);
          assert.deepEqual(report.counts, { auth: 1 }, `${spec}: ${text}`);
          assert.equal(report.spans.length, 1, `${spec}: ${text}`);
          const [span] = report.spans;
          assert.equal(span.rule, "auth", `${spec}: ${text}`);
          assert.equal(text.slice(span.start, span.end), masked, `${spec}: ${text}`);
          assert.deepEqual(redactor.findSpans(text), report.spans, `${spec}: ${text}`);
          // The exemption and the masked elements are a fixed point.
          assert.equal(redactor.scrub(expected), expected, `${spec}: ${expected}`);
          assert.equal(redactor.contains(expected), false, `${spec}: ${expected}`);
          assert.deepEqual(redactor.findSpans(expected), [], `${spec}: ${expected}`);
        },
      );
    }

    // Every surviving element is judged on its own and counted separately, so
    // a prefix exemption and a value exemption share one list.
    withHandle(
      CompiledRedactor.fromRules([
        Rule.builtin("auth", spec, {
          allowPrefixes: ["CustomScheme public-"],
          allowExact: ["also-ok"],
        }),
      ]),
      (redactor) => {
        const text = "Authorization: CustomScheme public-a, also-ok, secret-1, secret-2 request_id=abc";
        const expected = "Authorization: CustomScheme public-a, also-ok, ***, *** request_id=abc";
        assert.equal(redactor.scrub(text), expected, spec);
        const report = redactor.scrubReport(text);
        assert.deepEqual(report.counts, { auth: 2 }, spec);
        assert.deepEqual(
          report.spans.map((span) => text.slice(span.start, span.end)),
          ["secret-1", "secret-2"],
          spec,
        );
        assert.equal(redactor.scrub(expected), expected, spec);
      },
    );
  }
});

test("a strict auth allowlist keeps quoted values, parameter lists, and exact matches whole", () => {
  for (const spec of ["log:auth_headers_strict", "log:all"]) {
    const prefix = (allowPrefixes) =>
      CompiledRedactor.fromRules([Rule.builtin("auth", spec, { allowPrefixes })]);

    // A quoted value is one credential: it masks whole when the exemption does
    // not match it, and an exemption that does match covers it whole instead
    // of splitting at its quoted comma.
    const quoted = 'Authorization: CustomScheme "public-a, secret-b"';
    withHandle(prefix(["CustomScheme public-"]), (redactor) => {
      assert.equal(redactor.scrub(quoted), "Authorization: ***", spec);
    });
    for (const text of [quoted, 'Authorization: CustomScheme "public-a", secret-b']) {
      withHandle(prefix(['CustomScheme "public-']), (redactor) => {
        const expected = spec === "log:all" ? "Authorization: CustomScheme ***" : text;
        assert.equal(redactor.scrub(text), expected, `${spec}: ${text}`);
        assert.equal(redactor.contains(text), spec === "log:all", `${spec}: ${text}`);
        if (spec !== "log:all") {
          assert.deepEqual(redactor.findSpans(text), [], `${spec}: ${text}`);
        }
      });
    }

    // A `#auth-param` list is one structured credential, so an exemption that
    // matches it covers the whole value and never takes it apart. Under
    // `log:all`, an exempt strict candidate falls back to the non-strict
    // credential-only span whose subject excludes the scheme.
    const params = "Authorization: CustomScheme public-a=1, secret-b=2";
    withHandle(prefix(["CustomScheme public-"]), (redactor) => {
      assert.equal(
        redactor.scrub(params),
        spec === "log:all" ? "Authorization: CustomScheme ***" : params,
        spec,
      );
    });

    // A whole-value exemption is atomic in both spellings, even when a prefix
    // entry also matches.
    const text = "Authorization: CustomScheme public-a, secret-b";
    for (const allowPrefixes of [[], ["CustomScheme public-"]]) {
      withHandle(
        CompiledRedactor.fromRules([
          Rule.builtin("auth", spec, {
            allowExact: ["CustomScheme public-a, secret-b"],
            allowPrefixes,
          }),
        ]),
        (redactor) => {
          if (spec === "log:all") {
            assert.equal(redactor.scrub(text), "Authorization: CustomScheme ***", spec);
            assert.equal(redactor.contains(text), true, spec);
          } else {
            assert.equal(redactor.scrub(text), text, spec);
            assert.equal(redactor.contains(text), false, spec);
            assert.deepEqual(redactor.findSpans(text), [], spec);
          }
        },
      );
    }
  }
});

test("a strict auth allowlist reports UTF-16 spans after an astral prefix", () => {
  // The emoji occupies two UTF-16 code units, so a span reported in code points
  // or UTF-8 bytes would slice the wrong text here.
  const text = "\u{1f510} Authorization: CustomScheme public-a, secret-b";
  assert.equal([...text].length, text.length - 1, "the emoji is one scalar in two UTF-16 units");
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("auth", "log:auth_headers_strict", { allowPrefixes: ["CustomScheme public-"] }),
    ]),
    (redactor) => {
      const report = redactor.scrubReport(text);
      assert.equal(report.text, "\u{1f510} Authorization: CustomScheme public-a, ***");
      assert.equal(report.spans.length, 1);
      const [span] = report.spans;
      assert.equal(text.slice(span.start, span.end), "secret-b");
      assert.equal(span.start, text.indexOf("secret-b"));
      assert.deepEqual(redactor.findSpans(text), report.spans);
    },
  );
});

test("log presets preserve owner anchors across every scan surface", () => {
  const privateKey = "-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----";
  for (const [spec, ruleName, text, expected, secondCall, spans, anchors, secrets] of [
    [
      "log:all",
      "all",
      "Authorization: Bearer x-api-key: secret123",
      "Authorization: Bearer x-api-key: ***",
      "Authorization: Bearer x-api-key: ***",
      [[33, 42]],
      ["x-api-key: ***"],
      ["secret123"],
    ],
    [
      "log:all",
      "all",
      "Authorization: Bearer Cookie: sid=secret123",
      "Authorization: Bearer Cookie: ***",
      "Authorization: Bearer Cookie: ***",
      [[30, 43]],
      ["Cookie: ***"],
      ["sid=secret123"],
    ],
    [
      "log:all",
      "all",
      "Authorization: proxy_authorization : secret123",
      "Authorization: proxy_authorization : ***",
      "Authorization: proxy_authorization : ***",
      [[37, 46]],
      ["proxy_authorization : ***"],
      ["secret123"],
    ],
    [
      "log:all",
      "all",
      `Authorization: Bearer tok/${privateKey}`,
      "Authorization: Bearer ***/***",
      "Authorization: Bearer ***",
      [[22, 25], [26, 84]],
      [],
      ["tok", "BODY"],
    ],
    [
      "log:default",
      "default",
      "Authorization: Bearer Cookie: sid=secret123",
      "Authorization: Bearer Cookie: ***",
      "Authorization: Bearer Cookie: ***",
      [[30, 43]],
      ["Cookie: ***"],
      ["sid=secret123"],
    ],
    [
      "log:default",
      "default",
      "Authorization: Bearer access_token: secret123",
      "Authorization: Bearer access_token: ***",
      "Authorization: Bearer access_token: ***",
      [[36, 45]],
      ["access_token: ***"],
      ["secret123"],
    ],
    [
      "log:default",
      "default",
      `Authorization: Bearer tok/${privateKey}`,
      "Authorization: Bearer ***/***",
      "Authorization: Bearer ***",
      [[22, 25], [26, 84]],
      [],
      ["tok", "BODY"],
    ],
    [
      "log:default",
      "default",
      "Authorization: Bearer x-api-key:secret123",
      "Authorization: Bearer ***",
      "Authorization: Bearer ***",
      [[22, 41]],
      [],
      ["secret123"],
    ],
    [
      "log:default",
      "default",
      "Authorization: Bearer x-api-key=secret123",
      "Authorization: Bearer ***",
      "Authorization: Bearer ***",
      [[22, 41]],
      [],
      ["secret123"],
    ],
    [
      "log:default",
      "default",
      "Authorization: Bearer Authorization=opaque_tok",
      "Authorization: Bearer ***",
      "Authorization: Bearer ***",
      [[22, 46]],
      [],
      ["opaque_tok"],
    ],
  ]) {
    withHandle(
      CompiledRedactor.fromRules([Rule.builtin(ruleName, spec)]),
      (redactor) => {
        const expectedSpans = spans.map(([start, end]) => ({
          start,
          end,
          rule: ruleName,
          label: ruleName,
        }));
        const out = redactor.scrub(text);
        assert.equal(out, expected, `${spec}: ${text}`);
        assert.equal(redactor.scrub(out), secondCall, `${spec}: second call ${text}`);
        assert.equal(
          redactor.scrub(secondCall),
          secondCall,
          `${spec}: fixed point ${text}`,
        );
        const report = redactor.scrubReport(text);
        assert.equal(report.text, expected, `${spec}: report text ${text}`);
        assert.deepEqual(
          report.counts,
          spans.length === 0 ? {} : { [ruleName]: spans.length },
          `${spec}: counts ${text}`,
        );
        assert.deepEqual(report.spans, expectedSpans, `${spec}: report spans ${text}`);
        assert.deepEqual(redactor.findSpans(text), expectedSpans, `${spec}: findSpans ${text}`);
        assert.equal(redactor.contains(text), true, `${spec}: contains ${text}`);
        assert.deepEqual(redactor.matchedLabels(text), [ruleName], `${spec}: labels ${text}`);
        assert.equal(redactor.scrubFolded(text), expected, `${spec}: folded ${text}`);
        assert.deepEqual(
          redactor.findSpansFolded(text),
          expectedSpans,
          `${spec}: folded spans ${text}`,
        );
        assert.equal(redactor.containsFolded(text), true, `${spec}: folded contains ${text}`);
        assert.deepEqual(
          redactor.matchedLabelsFolded(text),
          [ruleName],
          `${spec}: folded labels ${text}`,
        );
        for (const anchor of anchors) {
          assert.ok(out.includes(anchor), `${spec}: ${text} lost ${anchor}`);
        }
        for (const secret of secrets) {
          assert.equal(out.includes(secret), false, `${spec}: ${text} leaked ${secret}`);
        }
      },
    );
  }
});

test("folded owner anchors keep their original spelling while the secret masks", () => {
  const text = "Authorization: Bearer x-api-\u200bkey: secret123";
  const expected = "Authorization: Bearer x-api-\u200bkey: ***";
  const start = text.indexOf("secret123");
  const configurations = [
    [[Rule.builtin("all", "log:all")], "all"],
    [
      [
        Rule.builtin("auth", "log:auth_headers"),
        Rule.builtin("keys", "log:api_key_headers"),
      ],
      "keys",
    ],
  ];
  const outputs = configurations.map(([rules]) =>
    withHandle(CompiledRedactor.fromRules(rules), (redactor) => redactor.scrubFolded(text)),
  );
  assert.deepEqual(outputs, [expected, expected]);

  for (const [rules, ruleName] of configurations) {
    withHandle(CompiledRedactor.fromRules(rules), (redactor) => {
      const out = redactor.scrubFolded(text);
      assert.equal(redactor.scrubFolded(out), expected, "the folded result is a fixed point");
      assert.equal(out.includes("secret123"), false, "the secret does not survive folding");
      assert.ok(out.includes("x-api-\u200bkey:"), "the original anchor spelling survives");
      assert.deepEqual(redactor.findSpansFolded(text), [
        { start, end: start + "secret123".length, rule: ruleName, label: ruleName },
      ]);
      assert.equal(redactor.containsFolded(text), true);
      assert.deepEqual(redactor.matchedLabelsFolded(text), [ruleName]);
    });
  }
});

test("folded anchor reconciliation keeps the owner replacement and label", () => {
  const text = "Authorization: Bearer x-api-\u200bkey: secret123";
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("auth", "log:auth_headers", { replace: Replace.literal("[auth]") }),
      Rule.builtin("keys", "log:api_key_headers", { replace: Replace.literal("[keys]") }),
    ]),
    (redactor) => {
      assert.equal(redactor.scrubFolded(text), "Authorization: Bearer x-api-\u200bkey: [keys]");
      assert.deepEqual(redactor.matchedLabelsFolded(text), ["keys"]);
    },
  );
});

test("folded owner anchors preserve spelling and reporting across builtin families", () => {
  for (const [rules, text, expected, anchor, secret, owner] of [
    [
      [
        Rule.builtin("auth", "log:auth_headers"),
        Rule.builtin("keys", "log:api_key_headers"),
      ],
      "Authorization: Bearer x-api-ke\uff59: secret123",
      "Authorization: Bearer x-api-ke\uff59: ***",
      "x-api-ke\uff59: ***",
      "secret123",
      "keys",
    ],
    [
      [
        Rule.builtin("auth", "log:auth_headers"),
        Rule.builtin("keys", "log:api_key_headers"),
      ],
      "Authorization: Bearer x-api-\u{e0041}key: secret123",
      "Authorization: Bearer x-api-\u{e0041}key: ***",
      "x-api-\u{e0041}key: ***",
      "secret123",
      "keys",
    ],
    [
      [
        Rule.builtin("auth", "log:auth_headers"),
        Rule.builtin("cookie", "log:cookie_headers"),
      ],
      "Authorization: Bearer Coo\u200bkie: sid=secret123",
      "Authorization: Bearer Coo\u200bkie: ***",
      "Coo\u200bkie: ***",
      "sid=secret123",
      "cookie",
    ],
    [
      [
        Rule.builtin("ext", "log:auth_headers_extended"),
        Rule.builtin("oauth", "log:oauth_tokens"),
      ],
      "Authorization: DPoP access_\u200btoken: secret123",
      "Authorization: DPoP access_\u200btoken: ***",
      "access_\u200btoken: ***",
      "secret123",
      "oauth",
    ],
    [
      [Rule.builtin("strict", "log:auth_headers_strict")],
      "Author\u200bization: Bearer secret123",
      "Author\u200bization: Bearer ***",
      "Author\u200bization: Bearer ***",
      "secret123",
      "strict",
    ],
    [
      [Rule.builtin("auth", "log:auth_headers")],
      "Authorization: Bearer tok/-----BEGIN PRI\u200bVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
      "Authorization: Bearer ***/-----BEGIN PRI\u200bVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
      "-----BEGIN PRI\u200bVATE KEY-----",
      "tok",
      "auth",
    ],
  ]) {
    withHandle(CompiledRedactor.fromRules(rules), (redactor) => {
      const mode = "nfkc_default_ignorable";
      const out = redactor.scrubFolded(text, mode);
      const start = text.indexOf(secret);
      assert.equal(out, expected, text);
      assert.equal(redactor.scrubFolded(out, mode), expected, `${text} fixed point`);
      assert.ok(out.includes(anchor), `${text} lost its owner anchor`);
      assert.equal(out.includes(secret), false, `${text} leaked ${secret}`);
      assert.deepEqual(redactor.findSpansFolded(text, { mode }), [
        { start, end: start + secret.length, rule: owner, label: owner },
      ]);
      assert.equal(redactor.containsFolded(text, mode), true);
      assert.deepEqual(redactor.matchedLabelsFolded(text, { mode }), [owner]);
    });
  }
});

test("folded auth preserves a PEM header after a deleted line break", () => {
  const privateKey = "-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----";
  const text = `Authorization: Bearer abcdef123456\n${privateKey}`;
  const expected = `Authorization: Bearer ***\n${privateKey}`;
  const mode = "ascii_printable";
  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("auth", "log:auth_headers")]),
    (redactor) => {
      const out = redactor.scrubFolded(text, mode);
      assert.equal(out, expected);
      assert.equal(redactor.scrubFolded(out, mode), expected);
      assert.equal(out.includes("abcdef123456"), false);
      assert.ok(out.includes(privateKey));
      assert.deepEqual(redactor.findSpansFolded(text, { mode }), [
        { start: 22, end: 34, rule: "auth", label: "auth" },
      ]);
    },
  );
});

test("folded bare-Bearer lanes preserve mid-value PEM headers", () => {
  const privateKey = "-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----";
  for (const spec of ["log:bare_bearer", "log:bare_bearer_strict"]) {
    for (const [separator, mode] of [
      ["\n", "ascii_printable"],
      ["\u{fb00}", "nfkc_default_ignorable"],
    ]) {
      const text = `Bearer abcdef123456${separator}${privateKey}`;
      const expected = `Bearer ***${separator}${privateKey}`;
      withHandle(CompiledRedactor.fromRules([Rule.builtin("bearer", spec)]), (redactor) => {
        const out = redactor.scrubFolded(text, mode);
        assert.equal(out, expected, `${spec} ${mode}`);
        assert.equal(redactor.scrubFolded(out, mode), expected, `${spec}: fixed point`);
        assert.equal(out.includes("abcdef123456"), false, `${spec}: leaked the credential`);
        assert.ok(out.includes(privateKey), `${spec}: lost the PEM header`);
        assert.deepEqual(redactor.findSpansFolded(text, { mode }), [
          { start: 7, end: 19, rule: "bearer", label: "bearer" },
        ]);
      });
    }
  }
});

test("folded reconciliation restores NFKC and deleted anchor boundaries", () => {
  const cases = [
    {
      mode: "nfkc_default_ignorable",
      text: "Authorization: Bearer abcdef123456\u{fb00}Coo\u200bkie: sid=secret123",
      expected: "Authorization: Bearer ***\u{fb00}Coo\u200bkie: ***",
      anchors: ["\u{fb00}Coo\u200bkie: ***"],
      secrets: ["abcdef123456", "sid=secret123"],
      spanSecrets: ["abcdef123456", "sid=secret123"],
    },
    {
      mode: "nfkc_renderless",
      text: "Authorization: Bearer x-api-ke\uff59: secret123\nCookie: sid=secret456\naccess_\u200btoken: secret789",
      expected:
        "Authorization: Bearer x-api-ke\uff59: ***\nCookie: ***\naccess_\u200btoken: ***",
      anchors: ["x-api-ke\uff59: ***", "Cookie: ***", "access_\u200btoken: ***"],
      secrets: ["secret123", "secret456", "secret789"],
      spanSecrets: ["secret123", "sid=secret456", "secret789"],
    },
    {
      mode: "ascii_printable",
      text: "Authorization: Bearer abcdef123456\u00e9Coo\u200bkie: sid=secret123",
      expected: "Authorization: Bearer ***\u00e9Coo\u200bkie: ***",
      anchors: ["\u00e9Coo\u200bkie: ***"],
      secrets: ["abcdef123456", "sid=secret123"],
      spanSecrets: ["abcdef123456", "sid=secret123"],
    },
    {
      mode: "ascii_printable",
      text: "Authorization: Bearer abcdef123456\n-----BEGIN PRI\u200bVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
      // The secret-owning folded span includes the deleted newline before
      // the PEM header, keeping the redacted result a fixed point.
      expected: "Authorization: Bearer ***",
      anchors: ["Authorization: Bearer ***"],
      secrets: ["abcdef123456", "BODY"],
    },
  ];
  for (const { mode, text, expected, anchors, secrets, spanSecrets = [] } of cases) {
    withHandle(CompiledRedactor.fromRules([Rule.builtin("all", "log:all")]), (redactor) => {
      const out = redactor.scrubFolded(text, mode);
      assert.equal(out, expected, `${mode}: ${text}`);
      assert.equal(redactor.scrubFolded(out, mode), expected, `${mode}: fixed point`);
      for (const anchor of anchors) {
        assert.ok(out.includes(anchor), `${mode}: lost ${anchor}`);
      }
      for (const secret of secrets) {
        assert.equal(out.includes(secret), false, `${mode}: leaked ${secret}`);
      }
      const spans = redactor.findSpansFolded(text, { mode });
      for (const secret of spanSecrets) {
        const start = text.indexOf(secret);
        assert.ok(
          spans.some((span) => span.start === start && span.end === start + secret.length),
          `${mode}: missing exact ${secret} span in ${JSON.stringify(spans)}`,
        );
      }
    });
  }
});

test("folded reconciliation preserves multiple repaired anchors in one scan", () => {
  const text =
    "Authorization: Bearer x-api-\u200bkey: secret123\nCookie: sid=secret456\naccess_\u200btoken: secret789";
  const expected =
    "Authorization: Bearer x-api-\u200bkey: ***\nCookie: ***\naccess_\u200btoken: ***";
  withHandle(CompiledRedactor.fromRules([Rule.builtin("all", "log:all")]), (redactor) => {
    const out = redactor.scrubFolded(text);
    assert.equal(out, expected);
    assert.equal(redactor.scrubFolded(out), expected);
    for (const secret of ["secret123", "secret456", "secret789"]) {
      assert.equal(out.includes(secret), false, `leaked ${secret}`);
    }
    for (const anchor of ["x-api-\u200bkey: ***", "Cookie: ***", "access_\u200btoken: ***"]) {
      assert.ok(out.includes(anchor), `lost ${anchor}`);
    }
    assert.deepEqual(
      redactor.findSpansFolded(text, { resolveOverlaps: false }),
      ["secret123", "sid=secret456", "secret789"].map((secret) => ({
        start: text.indexOf(secret),
        end: text.indexOf(secret) + secret.length,
        rule: "all",
        label: "all",
      })),
    );
  });
});

test("expanded all builtins match log:all on auth composition cases", () => {
  const privateKey = "-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----";
  const expandedRules = LOG_RULES_ALL.map((name) => Rule.builtin(name, `log:${name}`));
  for (const [text, expected, secondCall, anchor, secrets] of [
    [
      "Authorization: Bearer x-api-key: secret123",
      "Authorization: Bearer x-api-key: ***",
      "Authorization: Bearer x-api-key: ***",
      "x-api-key: ***",
      ["secret123"],
    ],
    [
      "Authorization: Bearer Cookie: sid=secret123",
      "Authorization: Bearer Cookie: ***",
      "Authorization: Bearer Cookie: ***",
      "Cookie: ***",
      ["sid=secret123"],
    ],
    [
      "Authorization: Token x-api-key: secret123",
      "Authorization: Token x-api-key: ***",
      "Authorization: Token x-api-key: ***",
      "x-api-key: ***",
      ["secret123"],
    ],
    [
      "Authorization: Basic Cookie: sid=secret123",
      "Authorization: Basic Cookie: ***",
      "Authorization: Basic Cookie: ***",
      "Cookie: ***",
      ["sid=secret123"],
    ],
    [
      "Authorization: DPoP x-api-key: secret123",
      "Authorization: DPoP x-api-key: ***",
      "Authorization: DPoP x-api-key: ***",
      "x-api-key: ***",
      ["secret123"],
    ],
    [
      "Authorization: DPoP Cookie: sid=secret123",
      "Authorization: DPoP Cookie: ***",
      "Authorization: DPoP Cookie: ***",
      "Cookie: ***",
      ["sid=secret123"],
    ],
    [
      "Authorization: proxy_authorization : secret123",
      "Authorization: proxy_authorization : ***",
      "Authorization: proxy_authorization : ***",
      "proxy_authorization : ***",
      ["secret123"],
    ],
    [
      `Authorization: Bearer tok/${privateKey}`,
      "Authorization: Bearer ***/***",
      "Authorization: Bearer ***",
      null,
      ["tok", "BODY"],
    ],
    [
      "(Authorization: Bearer abcdef123456)",
      "(Authorization: Bearer ***)",
      "(Authorization: Bearer ***)",
      "(Authorization: Bearer ***)",
      ["abcdef123456"],
    ],
  ]) {
    for (const rules of [
      [Rule.builtin("all", "log:all")],
      expandedRules,
    ]) {
      withHandle(CompiledRedactor.fromRules(rules), (redactor) => {
        const out = redactor.scrub(text);
        assert.equal(out, expected, text);
        assert.equal(redactor.scrub(out), secondCall, `${text} second call`);
        assert.equal(redactor.scrub(secondCall), secondCall, `${text} fixed point`);
        for (const secret of secrets) {
          assert.equal(out.includes(secret), false, `${text} leaked ${secret}`);
        }
        if (anchor !== null) {
          assert.ok(out.includes(anchor), `${text} lost ${anchor}`);
        }
      });
    }
    withHandle(
      CompiledRedactor.fromRules([Rule.builtin("all", "log:all")]),
      (preset) => {
        const range = (redactor) =>
          redactor.findSpans(text).map(({ start, end }) => [start, end]);
        withHandle(CompiledRedactor.fromRules(expandedRules), (expanded) => {
          assert.deepEqual(range(preset), range(expanded), `${text} spans`);
        });
      },
    );
  }
});

test("composed builtins gate anchor handoffs and preserve repr-escaped siblings", () => {
  withHandle(CompiledRedactor.fromRules([Rule.builtin("keys", "log:api_key_headers")]), (redactor) => {
    for (const [text, expected] of [
      ["x-api-key: Cookie: sid=secret123", "x-api-key: ***"],
      ["x-api-key: access_token=prefix secret123", "x-api-key: ***"],
      ["x-api-key: access_token=secret123", "x-api-key: ***"],
    ]) {
      assert.equal(redactor.scrub(text), expected, text);
      assert.equal(redactor.scrub(expected), expected, `${expected} is a fixed point`);
    }
  });

  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("keys", "log:api_key_headers"),
      Rule.builtin("auth", "log:auth_headers"),
    ]),
    (redactor) => {
      const text = "x-api-key: Authorization: Bearer secret123";
      assert.equal(redactor.scrub(text), "x-api-key: ***");
      assert.equal(redactor.scrub("x-api-key: ***"), "x-api-key: ***");
    },
  );

  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("keys", "log:api_key_headers"),
      Rule.builtin("oauth", "log:oauth_tokens"),
      Rule.builtin("cookies", "log:cookie_headers"),
      Rule.builtin("strict", "log:auth_headers_strict"),
    ]),
    (redactor) => {
      for (const [text, expected, secrets] of [
        [
          "x-api-key: access_token=prefix secret123",
          "x-api-key: ***",
          ["secret123"],
        ],
        [
          'x-api-key: Cookie: "sid=tok1" secret2',
          "x-api-key: ***",
          ["tok1", "secret2"],
        ],
        [
          "x-api-key: Authorization: Bearer secret123",
          "x-api-key: Authorization: Bearer ***",
          ["secret123"],
        ],
        [
          "x-api-key: access_token=secret123",
          "x-api-key: access_token=***",
          ["secret123"],
        ],
        [
          'x-api-key: access_token=tok status=200, c="raw-secret"',
          "x-api-key: ***",
          ["raw-secret"],
        ],
        [
          'x-api-key: Authorization: Bearer tok, status=200, c="raw-secret"',
          "x-api-key: ***",
          ["raw-secret"],
        ],
        [
          'Authorization: access_token=tok status=200, c="raw-secret"',
          "Authorization: ***",
          ["raw-secret"],
        ],
        [
          "x-api-key: access_token=tok, status=200, next=1 refresh_token=tok2",
          "x-api-key: access_token=***, status=200, next=1 refresh_token=***",
          [],
        ],
      ]) {
        const out = redactor.scrub(text);
        assert.equal(out, expected, text);
        assert.equal(redactor.scrub(expected), expected, `${expected} is a fixed point`);
        for (const secret of secrets) {
          assert.equal(out.includes(secret), false, `${text} leaked ${secret}`);
        }
      }
    },
  );

  const forward = CompiledRedactor.fromRules([
    Rule.builtin("keys", "log:api_key_headers", { stage: 0 }),
    Rule.builtin("oauth", "log:oauth_tokens", { stage: 1 }),
    Rule.builtin("cookies", "log:cookie_headers", { stage: 1 }),
    Rule.builtin("strict", "log:auth_headers_strict", { stage: 1 }),
  ]);
  const reverse = CompiledRedactor.fromRules([
    Rule.builtin("oauth", "log:oauth_tokens", { stage: 0 }),
    Rule.builtin("cookies", "log:cookie_headers", { stage: 0 }),
    Rule.builtin("strict", "log:auth_headers_strict", { stage: 0 }),
    Rule.builtin("keys", "log:api_key_headers", { stage: 1 }),
  ]);
  try {
    for (const text of [
      "x-api-key: access_token=prefix secret123\nx-api-key: Cookie: \"sid=tok1\" secret2\nx-api-key: Authorization: Custom secret789",
      "x-api-key: access_token=secret123\nx-api-key: Cookie: \"sid=tok1\"\nx-api-key: Authorization: Bearer secret789",
    ]) {
      const forwardOut = forward.scrub(text);
      const reverseOut = reverse.scrub(text);
      assert.equal(forwardOut, reverseOut, `${text} is stage-order independent`);
      for (const secret of ["secret123", "secret2", "secret789", "tok1"]) {
        assert.equal(forwardOut.includes(secret), false, `${text} leaked ${secret}`);
      }
      assert.equal(forward.scrub(forwardOut), forwardOut, `${text} is a fixed point`);
    }
  } finally {
    forward.free();
    reverse.free();
  }

  for (const [spec, text, expected] of [
    [
      "log:auth_headers_strict",
      String.raw`{'payload': '{"hdr": "Authorization: CustomScheme token=\\"raw-secret\\"", "next": "safe"}'}`,
      String.raw`{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}`,
    ],
    [
      "log:auth_headers_extended",
      String.raw`{'payload': '{"hdr": "Authorization: Digest username=\\"alice\\", response=\\"raw-secret\\"", "next": "safe"}'}`,
      String.raw`{'payload': '{"hdr": "Authorization: Digest ***", "next": "safe"}'}`,
    ],
    [
      "log:api_key_headers",
      String.raw`{'payload': '{"hdr": "x-api-key: token=\\"raw-secret\\"", "next": "safe"}'}`,
      String.raw`{'payload': '{"hdr": "x-api-key: ***", "next": "safe"}'}`,
    ],
    [
      "log:cookie_headers",
      String.raw`{'payload': '{"hdr": "Cookie: sid=\\"raw-secret\\"", "next": "safe"}'}`,
      String.raw`{'payload': '{"hdr": "Cookie: ***", "next": "safe"}'}`,
    ],
    [
      "log:oauth_tokens",
      String.raw`{'payload': '{"hdr": "access_token=\\"raw-secret\\"", "next": "safe"}'}`,
      String.raw`{'payload': '{"hdr": "access_token=***", "next": "safe"}'}`,
    ],
  ]) {
    withHandle(CompiledRedactor.fromRules([Rule.builtin("lane", spec)]), (redactor) => {
      assert.equal(redactor.scrub(text), expected, spec);
      assert.equal(redactor.scrub(expected), expected, `${spec} fixed point`);
      assert.equal(redactor.contains(text), true, spec);
      assert.deepEqual(redactor.matchedLabels(text), ["lane"], spec);
    });
  }
});

test("composed auth builtins preserve owner anchors across same-stage and multi-stage surfaces", () => {
  for (const [rules, text, expected, spans, ruleName, anchor, secrets] of [
    [
      [
        Rule.builtin("auth", "log:auth_headers"),
        Rule.builtin("cookie", "log:cookie_headers"),
      ],
      "Authorization: Bearer Cookie: sid=secret123",
      "Authorization: Bearer Cookie: ***",
      [[30, 43]],
      "cookie",
      "Cookie: ***",
      ["sid=secret123"],
    ],
    [
      [
        Rule.builtin("auth", "log:auth_headers"),
        Rule.builtin("keys", "log:api_key_headers"),
      ],
      "Authorization: Bearer x-api-key: secret123",
      "Authorization: Bearer x-api-key: ***",
      [[33, 42]],
      "keys",
      "x-api-key: ***",
      ["secret123"],
    ],
    [
      [
        Rule.builtin("ext", "log:auth_headers_extended"),
        Rule.builtin("oauth", "log:oauth_tokens"),
      ],
      "Authorization: DPoP access_token: secret123",
      "Authorization: DPoP access_token: ***",
      [[34, 43]],
      "oauth",
      "access_token: ***",
      ["secret123"],
    ],
    [
      [
        Rule.builtin("auth", "log:auth_headers", { stage: 0 }),
        Rule.builtin("cookie", "log:cookie_headers", { stage: 1 }),
      ],
      "Authorization: Bearer Cookie: sid=secret123",
      "Authorization: Bearer Cookie: ***",
      [[30, 43]],
      "cookie",
      "Cookie: ***",
      ["sid=secret123"],
    ],
    [
      [
        Rule.builtin("auth", "log:auth_headers", { stage: 0 }),
        Rule.builtin("ext", "log:auth_headers_extended", { stage: 1 }),
        Rule.builtin("strict", "log:auth_headers_strict", { stage: 2 }),
        Rule.builtin("cookie", "log:cookie_headers", { stage: 3 }),
      ],
      "Authorization: Bearer Cookie: sid=secret123",
      "Authorization: Bearer Cookie: ***",
      [[30, 43]],
      "cookie",
      "Cookie: ***",
      ["sid=secret123"],
    ],
    [
      [
        Rule.builtin("auth", "log:auth_headers", { stage: 0 }),
        Rule.builtin("oauth", "log:oauth_tokens", { stage: 1 }),
      ],
      "Authorization: Bearer access_token: secret123",
      "Authorization: Bearer access_token: ***",
      [[36, 45]],
      "oauth",
      "access_token: ***",
      ["secret123"],
    ],
  ]) {
    withHandle(CompiledRedactor.fromRules(rules), (redactor) => {
      const expectedSpans = spans.map(([start, end]) => ({
        start,
        end,
        rule: ruleName,
        label: ruleName,
      }));
      const out = redactor.scrub(text);
      assert.equal(out, expected, text);
      assert.equal(redactor.scrub(out), expected, `${text} is a fixed point`);
      assert.equal(redactor.scrubReport(text).text, expected, `${text} report text`);
      assert.deepEqual(redactor.scrubReport(text).counts, { [ruleName]: spans.length }, text);
      assert.deepEqual(redactor.scrubReport(text).spans, expectedSpans, text);
      assert.deepEqual(redactor.findSpans(text), expectedSpans, `${text} spans`);
      assert.equal(redactor.contains(text), true, `${text} contains`);
      assert.deepEqual(redactor.matchedLabels(text), [ruleName], `${text} labels`);
      assert.equal(redactor.scrubFolded(text), expected, `${text} folded`);
      assert.deepEqual(redactor.findSpansFolded(text), expectedSpans, `${text} folded spans`);
      assert.equal(redactor.containsFolded(text), true, `${text} folded contains`);
      assert.deepEqual(redactor.matchedLabelsFolded(text), [ruleName], `${text} folded labels`);
      assert.ok(out.includes(anchor), `${text} lost ${anchor}`);
      for (const secret of secrets) {
        assert.equal(out.includes(secret), false, `${text} leaked ${secret}`);
      }
    });
  }
});

test("standalone compiled auth builtins keep masking anchor-shaped values", () => {
  for (const [spec, text, expected, secret] of [
    [
      "log:auth_headers",
      "Authorization: Bearer Cookie:sid=secret123",
      "Authorization: Bearer ***",
      "sid=secret123",
    ],
    [
      "log:auth_headers",
      "Authorization: Bearer x-api-key:secret123",
      "Authorization: Bearer ***",
      "secret123",
    ],
    ["log:auth_headers", "Bearer Cookie:sid=secret123", "Bearer ***", "sid=secret123"],
    [
      "log:auth_headers_extended",
      "Authorization: DPoP access_token:secret123",
      "Authorization: DPoP ***",
      "secret123",
    ],
    [
      "log:auth_headers_extended",
      "Authorization: DPoP x-api-key:secret123",
      "Authorization: DPoP ***",
      "secret123",
    ],
  ]) {
    withHandle(CompiledRedactor.fromRules([Rule.builtin("auth", spec)]), (redactor) => {
      const out = redactor.scrub(text);
      assert.equal(out, expected, `${spec}: ${text}`);
      assert.equal(redactor.scrub(out), out, `${spec}: ${text} fixed point`);
      assert.equal(out.includes(secret), false, `${spec}: ${text} leaked ${secret}`);
      assert.equal(redactor.contains(text), true, `${spec}: ${text} contains`);
      assert.deepEqual(redactor.matchedLabels(text), ["auth"], `${spec}: ${text} labels`);
    });
  }
});

test("composed auth builtins preserve following legacy headers", () => {
  for (const header of [
    "X-Authorization",
    "X-Forwarded-Authorization",
    "Authorİzation",
    "Authorızation",
    "proxy_authorızation",
  ]) {
    const text = `Bearer abcdefghijklmnop1|${header}: Bearer opaque_tok`;
    const expected = `Bearer ***|${header}: Bearer ***`;
    withHandle(
      CompiledRedactor.fromRules([
        Rule.builtin("auth", "log:auth_headers"),
        Rule.builtin("strict", "log:auth_headers_strict"),
      ]),
      (redactor) => {
        const out = redactor.scrub(text);
        assert.equal(out, expected, header);
        assert.equal(out.includes("abcdefghijklmnop1"), false, header);
        assert.equal(out.includes("opaque_tok"), false, header);
        assert.ok(out.includes(`${header}: Bearer ***`), header);
        assert.equal(redactor.scrub(out), expected, `${header} fixed point`);
      },
    );
  }
});

test("log:all allowlists preserve anchor ownership", () => {
  for (const [allowExact, expected, labels, contains, spans] of [
    [["secret123"], "Authorization: Bearer x-api-key: secret123", [], false, []],
    [["x-api-key:"], "Authorization: Bearer x-api-key: ***", ["all"], true, [[33, 42]]],
  ]) {
    const text = "Authorization: Bearer x-api-key: secret123";
    withHandle(
      CompiledRedactor.fromRules([Rule.builtin("all", "log:all", { allowExact })]),
      (redactor) => {
        const expectedSpans = spans.map(([start, end]) => ({
          start,
          end,
          rule: "all",
          label: "all",
        }));
        const out = redactor.scrub(text);
        assert.equal(out, expected, JSON.stringify(allowExact));
        assert.equal(redactor.scrub(out), out, "allowlisted result is a fixed point");
        assert.equal(redactor.scrubReport(text).text, expected);
        assert.deepEqual(
          redactor.scrubReport(text).counts,
          spans.length === 0 ? {} : { all: spans.length },
        );
        assert.deepEqual(redactor.scrubReport(text).spans, expectedSpans);
        assert.deepEqual(redactor.findSpans(text), expectedSpans);
        assert.equal(redactor.contains(text), contains);
        assert.deepEqual(redactor.matchedLabels(text), labels);
        assert.equal(redactor.scrubFolded(text), expected);
        assert.equal(redactor.containsFolded(text), contains);
        assert.deepEqual(redactor.matchedLabelsFolded(text), labels);
      },
    );
  }
});

test("folded anchor reconciliation honours an allowlisted secret", () => {
  const text = "Authorization: Bearer x-api-\u200bkey: secret123";
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("all", "log:all", { allowExact: ["secret123"] }),
    ]),
    (redactor) => {
      assert.equal(redactor.scrubFolded(text), text);
      assert.deepEqual(redactor.findSpansFolded(text), []);
      assert.equal(redactor.containsFolded(text), false);
      assert.deepEqual(redactor.matchedLabelsFolded(text), []);
    },
  );
});

test("folded prefix exemptions survive cross-lane nested matches", () => {
  const mode = "nfkc_default_ignorable";
  for (const text of [
    "\u200bx-api-key: access_token=tok1, k2",
    "x-api-\u200bkey: access_token=tok1, k2",
  ]) {
    const expected = `${text.slice(0, text.indexOf("k2"))}***`;
    withHandle(
      CompiledRedactor.fromRules([
        Rule.builtin("all", "log:all", { allowPrefixes: ["access_token=tok1"] }),
      ]),
      (redactor) => {
        const out = redactor.scrubFolded(text, mode);
        assert.equal(out, expected);
        assert.equal(redactor.scrubFolded(out, mode), expected);
        const unresolved = redactor.findSpansFolded(text, { mode, resolveOverlaps: false });
        assert.deepEqual(
          unresolved.map((span) => [text.slice(span.start, span.end), span.label]),
          [["k2", "all"]],
        );
        assert.equal(redactor.containsFolded(text, mode), true);
        assert.deepEqual(redactor.matchedLabelsFolded(text, { mode }), ["all"]);
      },
    );
  }
});

test("an exempt strict builtin does not suppress an independent auth companion", () => {
  for (const companionSpec of ["log:auth_headers", "log:auth_headers_extended"]) {
    const text = "Authorization: Bearer abcdef123456";
    withHandle(
      CompiledRedactor.fromRules([
        Rule.builtin("strict", "log:auth_headers_strict", {
          allowExact: ["abcdef123456"],
        }),
        Rule.builtin("companion", companionSpec),
      ]),
      (redactor) => {
        const out = redactor.scrub(text);
        assert.equal(out, "Authorization: Bearer ***", companionSpec);
        assert.equal(out.includes("abcdef123456"), false, companionSpec);
        const expectedSpans = [
          { start: 22, end: 34, rule: "companion", label: "companion" },
        ];
        assert.deepEqual(redactor.scrubReport(text).counts, { companion: 1 }, companionSpec);
        assert.deepEqual(redactor.scrubReport(text).spans, expectedSpans, companionSpec);
        assert.deepEqual(redactor.findSpans(text), expectedSpans, companionSpec);
        assert.deepEqual(redactor.findSpans(text, false), expectedSpans, companionSpec);
        assert.equal(redactor.contains(text), true, companionSpec);
        assert.deepEqual(redactor.matchedLabels(text), ["companion"], companionSpec);
        assert.equal(redactor.scrubFolded(text), out, companionSpec);
        assert.deepEqual(redactor.findSpansFolded(text), expectedSpans, companionSpec);
        assert.deepEqual(
          redactor.findSpansFolded(text, { resolveOverlaps: false }),
          expectedSpans,
          companionSpec,
        );
        assert.equal(redactor.containsFolded(text), true, companionSpec);
        assert.deepEqual(redactor.matchedLabelsFolded(text), ["companion"], companionSpec);
        assert.equal(redactor.scrub(out), out, `${companionSpec} fixed point`);
      },
    );
  }
});

test("strict auth subsumption keeps independent preset lanes and folded companions", () => {
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("strict", "log:auth_headers_strict"),
      Rule.builtin("default", "log:default"),
    ]),
    (redactor) => {
      const text = "Authorization: Bearer Cookie: sid=secret123";
      const out = redactor.scrub(text);
      assert.equal(out, "Authorization: Bearer Cookie: ***");
      assert.equal(out.includes("secret123"), false);
      assert.equal(redactor.scrub(out), out);
    },
  );

  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0." + "A".repeat(43);
  for (const scheme of ["", "Bearer "]) {
    withHandle(
      CompiledRedactor.fromRules([
        Rule.builtin("strict", "log:auth_headers_strict", {
          replace: Replace.literal("[strict]"),
        }),
        Rule.builtin("default", "log:default", {
          priority: 10,
          replace: Replace.literal("[default]"),
        }),
      ]),
      (redactor) => {
        const text = `Authorization: ${scheme}${jwt}`;
        assert.equal(redactor.scrub(text), "Authorization: [default]", text);
        assert.equal(redactor.findSpans(text)[0].rule, "default", text);
      },
    );
  }

  for (const foldedText of [
    "Authori\u200bzation: Bearer abcdef123456",
    "Authori\u200bzation: Bearer abcdef1234567890",
  ]) {
    withHandle(
      CompiledRedactor.fromRules([
        Rule.builtin("strict", "log:auth_headers_strict"),
        Rule.builtin("companion", "log:auth_headers"),
      ]),
      (redactor) => {
        const mode = "nfkc_default_ignorable";
        assert.equal(redactor.scrubFolded(foldedText, mode), "Authori\u200bzation: Bearer ***");
        const spanLabels = redactor
          .findSpansFolded(foldedText, { mode, resolveOverlaps: false })
          .map((span) => span.label);
        assert.deepEqual(spanLabels, ["strict"]);
        assert.equal(redactor.containsFolded(foldedText, mode), true);
        assert.deepEqual(redactor.matchedLabelsFolded(foldedText, { mode }), spanLabels);
      },
    );
  }
  for (const preset of ["log:default", "log:all", "log:auth_headers"]) {
    withHandle(CompiledRedactor.fromRules([Rule.builtin("auth", preset)]), (redactor) => {
      const legacyNested = preset === "log:all" ? "Authorization: Bearer ***" : null;
      for (const [text, expected] of [
        [
          "Authorization: Bearer X-Authorization: Basic secret123",
          legacyNested ?? "Authorization: Bearer X-Authorization: Basic ***",
        ],
        [
          "Authorization: Bearer Author\u0130zation: Basic secret123",
          legacyNested ?? "Authorization: Bearer Author\u0130zation: Basic ***",
        ],
        [
          "Authorization: Bearer Authorization: Basic secret123",
          "Authorization: Bearer Authorization: Basic ***",
        ],
      ]) {
        assert.equal(redactor.scrub(text), expected, `${preset} raw`);
        assert.equal(
          redactor.scrubFolded(text, "nfkc_default_ignorable"),
          expected,
          `${preset} folded`,
        );
      }
      const wantNlX =
        preset === "log:all"
          ? "Authorization: ***\nX-Authorization: Basic ***"
          : "Authorization: Bearer\nX-Authorization: Basic ***";
      assert.equal(
        redactor.scrubFolded(
          "Authorization: Bearer\nX-Authorization: Basic secret123",
          "ascii_printable",
        ),
        wantNlX,
        `${preset} deleted newline X-Authorization`,
      );
      const wantNlUni =
        preset === "log:all"
          ? "Authorization: ***\nAuthor\u0130zation: Basic ***"
          : "Authorization: Bearer\nAuthor\u0130zation: Basic ***";
      assert.equal(
        redactor.scrubFolded(
          "Authorization: Bearer\nAuthor\u0130zation: Basic secret123",
          "renderless",
        ),
        wantNlUni,
        `${preset} deleted newline Unicode Authorization`,
      );
      if (preset !== "log:auth_headers") {
        const longLegacy = preset === "log:all" ? "Authorization: Bearer ***" : null;
        for (const [longText, longWant] of [
          [
            "Authorization: Bearer X-Very-Long-Custom-Prefix-Authori\u200bzation: Basic secret123",
            longLegacy ??
              "Authorization: Bearer X-Very-Long-Custom-Prefix-Authori\u200bzation: Basic ***",
          ],
          [
            "Authorization: Bearer tok|X-Very-Long-Custom-Prefix-Authori\u200bzation: Basic secret123",
            longLegacy ??
              "Authorization: Bearer ***|X-Very-Long-Custom-Prefix-Authori\u200bzation: Basic ***",
          ],
        ]) {
          assert.equal(
            redactor.scrubFolded(longText, "nfkc_default_ignorable"),
            longWant,
            `${preset} long hyphen folded`,
          );
        }
        assert.equal(
          redactor.scrubFolded(
            "Authorization: Bearer abc\nX-Very-Long-Custom-Prefix-Authorization: Basic secret123",
            "renderless",
          ),
          "Authorization: Bearer ***\nX-Very-Long-Custom-Prefix-Authorization: Basic ***",
          `${preset} long hyphen renderless`,
        );
      }
      if (preset === "log:all") {
        assert.equal(
          redactor.scrub("Authorization: Bearer \\cAuthor\u0131zation=Basic Basic secret123"),
          "Authorization: Bearer ***",
        );
        assert.equal(
          redactor.scrub('"Authorization: "Basic secret123'),
          '"Authorization: "Basic ***',
        );
        assert.equal(
          redactor.scrub('x-api-key: "Authorization: "Basic secret123'),
          "x-api-key: ***",
        );
        assert.equal(
          redactor.scrubFolded(
            "Authorization: Bearer abc\nAuthor\u0131zation: Basic secret123",
            "renderless",
          ),
          "Authorization: Bearer ***\nAuthor\u0131zation: Basic ***",
        );
      }
      if (preset === "log:default") {
        for (const [nlText, nlWant] of [
          [
            "Authorization: Bearer abc\nAuthorization: Basic secret123",
            "Authorization: Bearer ***\nAuthorization: Basic ***",
          ],
          [
            "Authorization: Bearer abc\nAuthorization=Basic secret123",
            "Authorization: Bearer ***\nAuthorization=Basic ***",
          ],
          [
            "Authorization: Bearer abc\nproxy_authorization: Basic secret123",
            "Authorization: Bearer ***\nproxy_authorization: Basic ***",
          ],
        ]) {
          assert.equal(redactor.scrubFolded(nlText, "renderless"), nlWant);
        }
      }
    });
  }
  const foldedText = "Authori\u200bzation: Bearer abcdef123456";
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("strict", "log:auth_headers_strict", {
        allowExact: ["abcdef123456"],
      }),
      Rule.builtin("companion", "log:auth_headers"),
    ]),
    (redactor) => {
      const out = redactor.scrubFolded(foldedText);
      assert.equal(out, "Authori\u200bzation: Bearer ***");
      assert.equal(out.includes("abcdef123456"), false);
      assert.deepEqual(redactor.findSpansFolded(foldedText, { resolveOverlaps: false }), [
        { start: 23, end: 35, rule: "companion", label: "companion" },
      ]);
      assert.equal(redactor.containsFolded(foldedText), true);
      assert.deepEqual(redactor.matchedLabelsFolded(foldedText), ["companion"]);
      assert.equal(redactor.scrubFolded(out), out);
    },
  );
});

test("strict auth provenance survives fusion with another preset lane", () => {
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0." + "A".repeat(43);
  const text = `Authorization: Bearer ${jwt}`;
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("all", "log:all"),
      Rule.builtin("companion", "log:auth_headers", {
        replace: Replace.literal("[companion]"),
      }),
    ]),
    (redactor) => {
      const expectedSpans = [
        { start: text.indexOf("Bearer"), end: text.length, rule: "all", label: "all" },
      ];
      const out = redactor.scrub(text);
      assert.equal(out, "Authorization: ***");
      assert.equal(out.includes(jwt), false, "the credential does not survive");
      assert.ok(out.startsWith("Authorization: "), "the header anchor survives");
      assert.equal(redactor.scrub(out), out, "the redacted output is a fixed point");
      assert.deepEqual(redactor.matchedLabels(text), ["all"]);
      assert.deepEqual(redactor.findSpans(text, false), expectedSpans);
      assert.equal(redactor.scrubFolded(text), out);
      assert.deepEqual(redactor.matchedLabelsFolded(text), ["all"]);
      assert.deepEqual(redactor.findSpansFolded(text, { resolveOverlaps: false }), expectedSpans);
    },
  );

  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("all", "log:all", {
        allowExact: [text.slice(text.indexOf("Bearer"))],
      }),
      Rule.builtin("companion", "log:auth_headers"),
    ]),
    (redactor) => {
      const out = redactor.scrub(text);
      assert.equal(out, "Authorization: Bearer ***");
      assert.equal(out.includes(jwt), false);
      assert.equal(redactor.scrub(out), out);
      assert.deepEqual(redactor.matchedLabels(text), ["all"]);
      const expectedSpans = [
        { start: text.indexOf(jwt), end: text.length, rule: "all", label: "all" },
      ];
      assert.deepEqual(redactor.findSpans(text, false), expectedSpans);
      assert.equal(redactor.scrubFolded(text), out);
      assert.deepEqual(redactor.matchedLabelsFolded(text), ["all"]);
      assert.deepEqual(redactor.findSpansFolded(text, { resolveOverlaps: false }), expectedSpans);
    },
  );
});

test("composed auth and secret builtins converge across rounds", () => {
  const privateKey = "-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----";
  const rules = [
    Rule.builtin("auth", "log:auth_headers", { stage: 0 }),
    Rule.builtin("secret", "log:secret_tokens", { stage: 1 }),
  ];
  const text = `Authorization: Bearer tok/${privateKey}`;
  withHandle(CompiledRedactor.fromRules(rules), (single) => {
    assert.equal(single.scrub(text), "Authorization: Bearer ***/***");
  });
  withHandle(CompiledRedactor.fromRules(rules, { maxRounds: 2 }), (converged) => {
    const out = converged.scrub(text);
    assert.equal(out, "Authorization: Bearer ***");
    assert.equal(converged.scrub(out), out);
    assert.equal(out.includes("BODY"), false);
    assert.equal(out.includes("tok/"), false);
    const expectedSpans = [
      { start: 22, end: 25, rule: "auth", label: "auth" },
      { start: 22, end: 84, rule: "auth", label: "auth" },
      { start: 26, end: 84, rule: "secret", label: "secret" },
    ];
    assert.equal(converged.scrubReport(text).text, out);
    assert.deepEqual(converged.scrubReport(text).counts, { auth: 2, secret: 1 });
    assert.deepEqual(converged.scrubReport(text).spans, expectedSpans);
    assert.deepEqual(converged.findSpans(text), expectedSpans);
    assert.equal(converged.contains(text), true);
    assert.deepEqual(converged.matchedLabels(text), ["auth", "secret"]);
  });
});

test("a compiled log:all redactor reports zero spans for api-key query fixed points while conninfo alone owns them", () => {
  for (const spec of ["log:api_key_headers", "log:all"]) {
    withHandle(CompiledRedactor.fromRules([Rule.builtin("cred", spec)]), (redactor) => {
      for (const text of ["?api_key=***", "?api_key=*** rejected", "?api_key=\u00a0*** trailing"]) {
        assert.equal(redactor.scrub(text), text, `${spec}: ${text}`);
        const report = redactor.scrubReport(text);
        assert.deepEqual(report.spans, [], `${spec}: ${text}`);
        assert.deepEqual(report.counts, {}, `${spec}: ${text}`);
        assert.deepEqual(redactor.findSpans(text), [], `${spec}: ${text}`);
        assert.equal(redactor.contains(text), false, `${spec}: ${text}`);
        assert.deepEqual(redactor.matchedLabels(text), [], `${spec}: ${text}`);
      }
      const text = "GET https://x/v1?api_key=tok_secret rejected";
      assert.equal(redactor.scrub(text), "GET https://x/v1?api_key=*** rejected", spec);
      const report = redactor.scrubReport(text);
      assert.deepEqual(report.counts, { cred: 1 }, spec);
      assert.equal(report.spans.length, 1, spec);
      const [span] = report.spans;
      assert.equal(span.rule, "cred", spec);
      assert.equal(span.label, "cred", spec);
      assert.equal(text.slice(span.start, span.end), "tok_secret", spec);
      assert.deepEqual(redactor.findSpans(text), report.spans, spec);
      assert.equal(redactor.contains(text), true, spec);
      assert.deepEqual(redactor.matchedLabels(text), ["cred"], spec);
    });
  }

  for (const spec of [
    "log:default",
    "log:uri_query_creds_extended",
    "log:uri_query_creds_bare",
  ]) {
    withHandle(CompiledRedactor.fromRules([Rule.builtin("cred", spec)]), (redactor) => {
      for (const text of ["?api_key=***", "?api_key=*** rejected"]) {
        assert.equal(redactor.scrub(text), text, `${spec}: ${text}`);
        const report = redactor.scrubReport(text);
        assert.deepEqual(report.counts, { cred: 1 }, `${spec}: ${text}`);
        assert.equal(report.spans.length, 1, `${spec}: ${text}`);
        const [span] = report.spans;
        assert.equal(text.slice(span.start, span.end), "***", `${spec}: ${text}`);
        assert.equal(redactor.contains(text), true, `${spec}: ${text}`);
      }
    });
  }

  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("all", "log:all")]),
    (redactor) => {
      for (const [text, expected, slices] of [
        [
          '{"url": "https://x?api_key=tok", "status": 401}',
          '{"url": "https://x?api_key=***", "status": 401}',
          ["tok"],
        ],
        [
          '{"url":"https://x?api_key=tok","next":"https://y?token=secret&ok=1"}',
          '{"url":"https://x?api_key=***","next":"https://y?token=***&ok=1"}',
          ["tok", "secret"],
        ],
        [
          '{"url":"https://x?api_key=abc;password=secret", "status": 401}',
          '{"url":"https://x?api_key=***", "status": 401}',
          ["abc;password=secret"],
        ],
        [
          "curl -H 'GET https://x/v1?api_key=tok_secret' https://y",
          "curl -H 'GET https://x/v1?api_key=***' https://y",
          ["tok_secret"],
        ],
        [
          "?api_key=\u00a0\u{1f510}secret trailing",
          "?api_key=\u00a0*** trailing",
          ["\u{1f510}secret"],
        ],
        [
          'GET https://x?api_key="a&token=secret" rejected',
          'GET https://x?api_key="***" rejected',
          ["a&token=secret"],
        ],
      ]) {
        assert.equal(redactor.scrub(text), expected, text);
        if (text.startsWith("{")) {
          assert.deepEqual(JSON.parse(redactor.scrub(text)), JSON.parse(expected), text);
        }
        const report = redactor.scrubReport(text);
        assert.deepEqual(
          report.spans.map((span) => text.slice(span.start, span.end)),
          slices,
          text,
        );
        assert.deepEqual(redactor.findSpans(text), report.spans, text);
      }
    },
  );

  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("all", "log:all", { allowExact: ["public-tok"] }),
    ]),
    (redactor) => {
      const text = "?api_key=public-tok&password=secret";
      assert.equal(redactor.scrub(text), "?api_key=public-tok&password=***");
      assert.deepEqual(redactor.matchedLabels(text), ["all"]);
    },
  );
});

test("a compiled log:all redactor slices URI-query and correlation-tail spans in UTF-16 code units", () => {
  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("all", "log:all")]),
    (redactor) => {
      for (const [text, expected, slices] of [
        [
          "\u{1f510} GET https://x/v1?api_key=tok_secret rejected",
          "\u{1f510} GET https://x/v1?api_key=*** rejected",
          ["tok_secret"],
        ],
        [
          "\u{1f510} Authorization: Bearer~2cfeea2142b1&hunter2secret",
          "\u{1f510} Authorization: Bearer~2cfeea2142b1&***",
          ["hunter2secret"],
        ],
        [
          "\u{1f510} Authorization: Bearer super_secret_token_987654321 :: 401",
          "\u{1f510} Authorization: Bearer *** :: 401",
          ["super_secret_token_987654321"],
        ],
        [
          "\u{1f510} ?authorization=Bearer~2cfeea2142b1 :: 401SECRET",
          "\u{1f510} ?authorization=Bearer~2cfeea2142b1 ***",
          [":: 401SECRET"],
        ],
      ]) {
        assert.equal(redactor.scrub(text), expected, text);
        const report = redactor.scrubReport(text);
        assert.deepEqual(
          report.spans.map((span) => text.slice(span.start, span.end)),
          slices,
          text,
        );
        assert.deepEqual(redactor.findSpans(text), report.spans, text);
      }
      for (const text of [
        "\u{1f510} ?api_key=*** rejected",
        "\u{1f510} Authorization: Bearer~2cfeea2142b1 :: 401",
        "\u{1f510} ?authorization=Bearer~2cfeea2142b1 rejected",
      ]) {
        assert.equal(redactor.scrub(text), text, text);
        assert.deepEqual(redactor.scrubReport(text).spans, [], text);
        assert.equal(redactor.contains(text), false, text);
      }
    },
  );
  for (const spec of [
    "log:auth_headers",
    "log:auth_headers_extended",
    "log:auth_headers_strict",
    "log:all",
  ]) {
    withHandle(CompiledRedactor.fromRules([Rule.builtin("cred", spec)]), (redactor) => {
      const literal = "Authorization: Bearer super_secret_token_987654321 :: 401";
      assert.equal(redactor.scrub(literal), "Authorization: Bearer *** :: 401", spec);
      const report = redactor.scrubReport(literal);
      assert.equal(report.spans.length, 1, spec);
      const [span] = report.spans;
      assert.equal(
        literal.slice(span.start, span.end),
        "super_secret_token_987654321",
        spec,
      );
    });
  }
});

test("compiled redactors keep boundaries valid in JSON with UTF-16 spans", () => {
  withHandle(CompiledRedactor.fromRules([Rule.builtin("all", "log:all")]), (redactor) => {
    const c1 = "\u{1f510} GET https://x?api_key=\\tSECRETMARK42 rejected";
    assert.equal(redactor.scrub(c1), "\u{1f510} GET https://x?api_key=\\t*** rejected");
    let report = redactor.scrubReport(c1);
    assert.equal(report.spans.length, 1);
    assert.equal(c1.slice(report.spans[0].start, report.spans[0].end), "SECRETMARK42");

    const spaced =
      '{"note":"\u{1f510}","url": "https://x?password=secret", "token": "SECRETMARK42"}';
    const spacedExpected = '{"note":"\u{1f510}","url": "https://x?password=***"}';
    const spacedOut = redactor.scrub(spaced);
    assert.equal(spacedOut, spacedExpected);
    assert.deepEqual(JSON.parse(spacedOut), JSON.parse(spacedExpected));
    assert.equal(redactor.scrub(spacedOut), spacedOut);
    report = redactor.scrubReport(spaced);
    assert.equal(report.spans.length, 1);
    assert.equal(
      spaced.slice(report.spans[0].start, report.spans[0].end),
      'secret", "token": "SECRETMARK42',
    );

    const nested =
      '{"note":"\u{1f510}","request":{"url":"https://x?password=secret","method":"POST"},"status":200}';
    const nestedExpected =
      '{"note":"\u{1f510}","request":{"url":"https://x?password=***","method":"POST"},"status":200}';
    const nestedOut = redactor.scrub(nested);
    assert.equal(nestedOut, nestedExpected);
    assert.deepEqual(JSON.parse(nestedOut), JSON.parse(nestedExpected));
    assert.equal(redactor.scrub(nestedOut), nestedOut);
    report = redactor.scrubReport(nested);
    assert.equal(report.spans.length, 1);
    assert.equal(nested.slice(report.spans[0].start, report.spans[0].end), "secret");
  });

  withHandle(CompiledRedactor.fromRules([Rule.builtin("strict", "log:auth_headers_strict")]), (redactor) => {
    const quoted =
      '\u{1f510} Authorization: Bearer abcdef123456 :: 401 "ApiKey SECRETMARK42"';
    assert.equal(redactor.scrub(quoted), "\u{1f510} Authorization: Bearer ***");
    const report = redactor.scrubReport(quoted);
    assert.equal(report.spans.length, 1);
    assert.equal(
      quoted.slice(report.spans[0].start, report.spans[0].end),
      'abcdef123456 :: 401 "ApiKey SECRETMARK42"',
    );
    const clean = 'Authorization: Bearer abcdef123456 :: 401 "Bearer ***"';
    assert.equal(redactor.scrub(clean), 'Authorization: Bearer *** :: 401 "Bearer ***"');
  });

  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("keys", "log:api_key_headers"),
      Rule.builtin("lp", "log:libpq_conninfo_creds", { priority: 10, replace: "[LIB]" }),
    ]),
    (redactor) => {
      const text = "\u{1f510} ?api_key=abc&Authorization: Bearer;password=secret";
      assert.equal(redactor.scrub(text), "\u{1f510} ?api_key=***");
      assert.deepEqual(redactor.matchedLabels(text), ["keys"]);
      const report = redactor.scrubReport(text);
      assert.equal(report.spans.length, 1);
      assert.equal(report.spans[0].rule, "keys");
      assert.equal(
        text.slice(report.spans[0].start, report.spans[0].end),
        "abc&Authorization: Bearer;password=secret",
      );
    },
  );

  for (const replacement of ["REDACTED", "[REDACTED]"]) {
    withHandle(
      CompiledRedactor.fromRules(
        [
          Rule.builtin("keys", "log:api_key_headers", {
            allowPrefixes: ["sk-"],
            replace: replacement,
            stage: 0,
          }),
          Rule.builtin("query", "log:uri_query_creds_extended", { stage: 1 }),
        ],
        { maxRounds: 2 },
      ),
      (redactor) => {
        const text = "\u{1f510} GET https://x?api_key=other";
        const expected = `\u{1f510} GET https://x?api_key=${replacement}`;
        assert.equal(redactor.scrub(text), expected);
        assert.equal(redactor.scrubFolded(text), expected);
        assert.equal(redactor.scrub(expected), expected);
        assert.deepEqual(redactor.scrubReport(text).counts, { keys: 1 });
        assert.deepEqual(redactor.matchedLabels(text), ["keys"]);
        const report = redactor.scrubReport(text);
        assert.equal(report.spans.length, 1);
        assert.equal(report.spans[0].rule, "keys");
        assert.equal(text.slice(report.spans[0].start, report.spans[0].end), "other");
      },
    );
  }
});

// --- the handle lifetime --------------------------------------------------

test("a compiled redactor releases its handle once, and every later call refuses", () => {
  const redactor = CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]);
  assert.equal(typeof redactor[Symbol.dispose], "function");
  assert.equal(redactor.scrub("sk-abc12345"), "***");

  redactor.free();
  // A double free is a no-op, not a fault: `using` plus an explicit `free()` is safe.
  redactor.free();
  redactor[Symbol.dispose]();

  for (const call of [
    () => redactor.scrub("sk-abc12345"),
    () => redactor.scrubReport("sk-abc12345"),
    () => redactor.findSpans("sk-abc12345"),
    () => redactor.contains("sk-abc12345"),
    () => redactor.scrubFolded("sk-abc12345"),
    () => redactor.containsFolded("sk-abc12345"),
    () => redactor.findSpansFolded("sk-abc12345"),
  ]) {
    refused("handle_disposed", call);
  }

  // The released handle left the module usable: a fresh compile still scrubs.
  withHandle(CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]), (fresh) => {
    assert.equal(fresh.scrub("sk-abc12345"), "***");
  });
});

test("a compiled key matcher releases its handle once, and every later call refuses", () => {
  const matcher = CompiledKeyMatcher.fromKeys(["token"]);
  assert.equal(typeof matcher[Symbol.dispose], "function");
  assert.equal(matcher.isSensitive("x.token"), true);

  matcher[Symbol.dispose]();
  matcher.free();
  matcher.free();

  for (const call of [() => matcher.isSensitive("x.token"), () => matcher.matchingKey("x.token")]) {
    refused("handle_disposed", call);
  }
});

test("folded short matches do not prove anchor value coverage", () => {
  const text = "Cookie: a=1 x-api-\u200bkey: sk-SECRET123";
  const mode = "nfkc_default_ignorable";
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("cookie", "log:cookie_headers"),
      Rule.builtin("keys", "log:api_key_headers", { allowExact: ["sk-SECRET123"] }),
      Rule.literals("prefix", ["sk-"]),
    ]),
    (redactor) => {
      assert.equal(redactor.scrub(text), "Cookie: ***");
      const out = redactor.scrubFolded(text, mode);
      assert.equal(out, "Cookie: ***");
      assert.equal(out.includes("SECRET123"), false);
      assert.equal(redactor.scrubFolded(out, mode), out);
      assert.deepEqual(redactor.findSpansFolded(text, { mode }), redactor.findSpans(text));
      assert.deepEqual(
        redactor.findSpansFolded(text, { mode, resolveOverlaps: false }),
        redactor.findSpans(text, false),
      );
      assert.equal(redactor.containsFolded(text, mode), true);
      assert.deepEqual(
        new Set(redactor.matchedLabelsFolded(text, { mode })),
        new Set(redactor.matchedLabels(text)),
      );
    },
  );
});

test("folded redaction reconciles anchors monotonically across rules and containers", () => {
  const cases = [
    ["Cookie: a=1 Cookie: sid=secret\u200b", "Cookie: ***"],
    ['Authorization: "a=1 x-api-key: secret\u200b"', 'Authorization: "***"'],
    ['x-api-key: Cookie: "sid=tok1"\u200b', "x-api-key: ***"],
    [
      '["access_token=\\"ZK9SECRET\\"", {"next": "safe"}]',
      '["access_token=\\"***\\"", {"next": "safe"}]',
    ],
  ];
  withHandle(CompiledRedactor.fromRules([Rule.builtin("all", "log:all")]), (redactor) => {
    for (const [text, expected] of cases) {
      assert.equal(redactor.scrub(text), expected, text);
      const folded = redactor.scrubFolded(text, "nfkc_default_ignorable");
      assert.equal(folded, expected, `${text} folded`);
      assert.equal(
        redactor.scrubFolded(folded, "nfkc_default_ignorable"),
        expected,
        `${text} fixed point`,
      );
      assert.deepEqual(
        redactor.findSpansFolded(text, { mode: "nfkc_default_ignorable" }),
        redactor.findSpans(text),
        `${text} spans`,
      );
    }
  });
});

// --- multi-stage folded monotonicity --------------------------------------

/**
 * Assert one folded scrub masks every named secret, lands on its exact expected
 * bytes, fires the predicate, and is its own one-call fixed point. `mode`
 * undefined deliberately omits the mode argument so the default is exercised.
 */
function assertFoldedMasks(redactor, text, mode, expected, secrets) {
  const scan = (input) =>
    mode === undefined ? redactor.scrubFolded(input) : redactor.scrubFolded(input, mode);
  const out = scan(text);
  assert.equal(out, expected, `${JSON.stringify(text)} in ${String(mode)}`);
  for (const secret of secrets) {
    assert.equal(
      out.includes(secret),
      false,
      `${JSON.stringify(secret)} leaked in ${JSON.stringify(out)}`,
    );
  }
  assert.equal(scan(out), out, `${JSON.stringify(text)} in ${String(mode)} fixed point`);
  assert.equal(
    mode === undefined ? redactor.containsFolded(text) : redactor.containsFolded(text, mode),
    true,
    `${JSON.stringify(text)} in ${String(mode)} did not fire`,
  );
  return out;
}

test("multi-stage folded spans track UTF-16 offsets around astral characters and lone surrogates", () => {
  const case1 = ruleParityRules("folded-monotonic-multistage-oauth-then-kv");
  withHandle(CompiledRedactor.fromRules(case1), (redactor) => {
    const astral = "\u{1F510}access_token: tok123\npassword: pwd123";
    assertFoldedMasks(redactor, astral, undefined, "\u{1F510}access_token: ***", [
      "tok123",
      "pwd123",
    ]);
    assert.deepEqual(redactor.findSpansFolded(astral), [
      { rule: "oauth", label: "oauth", start: 16, end: 32 },
      { rule: "password_kv", label: "password_kv", start: 16, end: 39 },
    ]);
    assert.equal(astral.slice(16, 32), "tok123\npassword:");
    assert.deepEqual(redactor.findSpansFolded(astral, { resolveOverlaps: false }), [
      { rule: "oauth", label: "oauth", start: 16, end: 32 },
      { rule: "oauth", label: "oauth", start: 16, end: 22 },
      { rule: "password_kv", label: "password_kv", start: 23, end: 39 },
    ]);

    const between = "access_token: tok123\u{1F510}\npassword: pwd123";
    assertFoldedMasks(redactor, between, undefined, "access_token: ***", ["tok123", "pwd123"]);
    assert.deepEqual(redactor.findSpansFolded(between), [
      { rule: "oauth", label: "oauth", start: 14, end: 32 },
      { rule: "password_kv", label: "password_kv", start: 14, end: 39 },
    ]);
    assert.equal(between.slice(14, 32), "tok123\u{1F510}\npassword:");
    assert.equal(between.slice(14, 22), "tok123\u{1F510}");
    assert.deepEqual(redactor.findSpansFolded(between, { resolveOverlaps: false }), [
      { rule: "oauth", label: "oauth", start: 14, end: 32 },
      { rule: "oauth", label: "oauth", start: 14, end: 22 },
      { rule: "password_kv", label: "password_kv", start: 23, end: 39 },
    ]);

    const split = "access_token: tok\ud800123\npassword: pwd123";
    for (const mode of [undefined, "renderless", "nfkc_renderless"]) {
      assertFoldedMasks(redactor, split, mode, "access_token: ***", ["tok123", "pwd123"]);
    }
    assert.deepEqual(redactor.findSpansFolded(split), [
      { rule: "oauth", label: "oauth", start: 14, end: 31 },
      { rule: "password_kv", label: "password_kv", start: 14, end: 38 },
    ]);
  });

  withHandle(
    CompiledRedactor.fromRules(ruleParityRules("folded-monotonic-multistage-kv-then-kv")),
    (redactor) => {
      const split = "token: t\ud800ok123\npassword: pwd123";
      for (const mode of [undefined, "renderless"]) {
        assertFoldedMasks(redactor, split, mode, "token: ***", ["tok123", "pwd123"]);
      }
      assert.deepEqual(redactor.findSpansFolded(split), [
        { rule: "token_kv", label: "token_kv", start: 0, end: 24 },
        { rule: "password_kv", label: "password_kv", start: 0, end: 31 },
      ]);
    },
  );
});

test("multi-stage folded budget does not charge raw shadow spans", () => {
  const rules = ruleParityRules("folded-monotonic-multistage-kv-then-kv");
  withHandle(CompiledRedactor.fromRules(rules, { maxSpans: 1 }), (redactor) => {
    const text = "token: tok123\npassword=pwd123";
    const out = assertFoldedMasks(redactor, text, "nfkc_renderless", "token: ***", ["pwd123"]);
    assert.equal(redactor.scrubFolded(out, "nfkc_renderless"), out);
  });
});

test("multi-stage folded unresolved spans keep projected obligation geometry", () => {
  const oauth = ruleParityCase("folded-monotonic-multistage-oauth-then-kv");
  withHandle(CompiledRedactor.fromRules(oauth.rules), (redactor) => {
    assert.deepEqual(
      redactor.findSpansFolded(oauth.text, {
        mode: oauth.fold_mode,
        resolveOverlaps: false,
      }),
      [
        { rule: "oauth", label: "oauth", start: 14, end: 30 },
        { rule: "oauth", label: "oauth", start: 14, end: 20 },
        { rule: "password_kv", label: "password_kv", start: 21, end: 37 },
      ],
    );
  });

  const anchor = ruleParityCase("folded-monotonic-replacement-created-anchor-multistage");
  withHandle(CompiledRedactor.fromRules(anchor.rules), (redactor) => {
    const unresolved = redactor.findSpansFolded(anchor.text, {
      mode: anchor.fold_mode,
      resolveOverlaps: false,
    });
    assert.equal(unresolved.some((span) => span.rule === "password_kv"), false);
  });
});
